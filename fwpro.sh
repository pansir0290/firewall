#!/bin/bash

# ====================================================================
# 智能防火墙交互管理工具 (永久生效版 - 兼容 Docker / ICMP)
# ====================================================================

SCRIPT_PATH=$(realpath "$0" 2>/dev/null || echo "$0")
[ -f "$SCRIPT_PATH" ] && [ ! -x "$SCRIPT_PATH" ] && chmod +x "$SCRIPT_PATH" 2>/dev/null

if [ "$EUID" -ne 0 ]; then
    echo "错误：请使用 root 权限运行此脚本！"
    exit 1
fi

FIREWALL_MODE=""

# 检测是否有 Docker 正在运行/存在
has_docker() {
    command -v docker >/dev/null 2>&1 && (systemctl is-active --quiet docker 2>/dev/null || [ -d /var/lib/docker ])
}

# 核心：保存并固化规则
save_rules() {
    echo "正在固化防火墙规则到系统..."
    if [ "$FIREWALL_MODE" = "nftables" ]; then
        nft list ruleset > /etc/nftables.conf
        systemctl enable nftables >/dev/null 2>&1
        echo "-> [nftables] 规则已保存至 /etc/nftables.conf (已设为开机启动)。"
    else
        mkdir -p /etc/iptables
        iptables-save > /etc/iptables/rules.v4
        ip6tables-save > /etc/iptables/rules.v6
        if [ -x "/usr/sbin/netfilter-persistent" ]; then
            netfilter-persistent save >/dev/null 2>&1
        fi
        systemctl enable iptables >/dev/null 2>&1
        echo "-> [iptables] 规则已保存至 /etc/iptables/ (已设为开机启动)。"
    fi
}

apply_rule() {
    local proto=$1
    local port=$2
    local action=$3

    if [ "$FIREWALL_MODE" = "nftables" ]; then
        # 避免重复添加完全相同的端口放行规则
        if ! nft list chain inet filter input 2>/dev/null | grep -qE "\\b${proto} dport ${port} ${action}\\b"; then
            nft add rule inet filter input $proto dport $port $action 2>/dev/null
        fi
    else
        local ipt_port="${port//-/:}"
        if ! iptables -C INPUT -p "$proto" --dport "$ipt_port" -j ACCEPT 2>/dev/null; then
            iptables -A INPUT -p "$proto" --dport "$ipt_port" -j ACCEPT 2>/dev/null
        fi
        if ! ip6tables -C INPUT -p "$proto" --dport "$ipt_port" -j ACCEPT 2>/dev/null; then
            ip6tables -A INPUT -p "$proto" --dport "$ipt_port" -j ACCEPT 2>/dev/null
        fi
    fi
}

detect_firewall() {
    if command -v nft &> /dev/null; then
        FIREWALL_MODE="nftables"
    else
        FIREWALL_MODE="iptables"
        if ! command -v iptables &> /dev/null; then
            echo "正在安装防火墙组件..."
            apt update && apt install -y iptables iproute2 iptables-persistent 2>/dev/null || yum install -y iptables iptables-services 2>/dev/null
        fi
    fi
}

register_shortcut() {
    if [ "$SCRIPT_PATH" != "/usr/local/bin/fw" ]; then
        cp "$SCRIPT_PATH" /usr/local/bin/fw 2>/dev/null
        chmod +x /usr/local/bin/fw 2>/dev/null
    fi
    local alias_cmd="alias fw='/usr/local/bin/fw'"
    for rc_file in "/etc/bash.bashrc" "/etc/bashrc" "$HOME/.bashrc" "$HOME/.zshrc"; do
        if [ -f "$rc_file" ] && ! grep -q "alias fw=" "$rc_file"; then
            echo -e "\n# 智能防火墙快捷键\n$alias_cmd" >> "$rc_file"
        fi
    done
}

auto_allow_current_ports() {
    local ports
    ports=$(ss -tuln | awk 'NR>1 {print $5}' | sed -E 's/.*://' | grep -E '^[0-9]+$' | sort -nu)
    for port in $ports; do
        apply_rule tcp "$port" accept
        apply_rule udp "$port" accept
    done
}

init_firewall() {
    echo "正在初始化防火墙策略（保留 PING 与 Docker 转发）..."
    if [ "$FIREWALL_MODE" = "nftables" ]; then
        nft flush ruleset
        nft add table inet filter
        nft add chain inet filter input { type filter hook input priority 0 \; policy drop \; }
        # 关键修改 1：forward 改为 accept，避免误杀 Docker / NPM 容器转发
        nft add chain inet filter forward { type filter hook forward priority 0 \; policy accept \; }
        nft add chain inet filter output { type filter hook output priority 0 \; policy accept \; }

        nft add rule inet filter input iif "lo" accept
        nft add rule inet filter input ct state established,related accept
        # 关键修改 2：放行 ICMPv4 与 ICMPv6（保证 ping / mtr / ND 正常）
        nft add rule inet filter input ip protocol icmp icmp type echo-request accept
        nft add rule inet filter input meta l4proto ipv6-icmp icmpv6 type { echo-request, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, packet-too-big } accept
    else
        for cmd in iptables ip6tables; do
            $cmd -F INPUT 2>/dev/null
            $cmd -P INPUT DROP
            # 关键修改 1：保留 FORWARD 默认放行，不破坏 Docker 链
            $cmd -P FORWARD ACCEPT
            $cmd -P OUTPUT ACCEPT
            $cmd -A INPUT -i lo -j ACCEPT
            $cmd -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
        done
        iptables -A INPUT -p icmp --icmp-type echo-request -j ACCEPT
        ip6tables -A INPUT -p icmpv6 -j ACCEPT
    fi

    apply_rule tcp 22 accept
    apply_rule tcp 443 accept
    auto_allow_current_ports
    save_rules

    # 关键修改 3：若存在 Docker，重载/重启以确保链与转发状态一致
    if has_docker; then
        echo "检测到 Docker，正在同步容器网络..."
        systemctl restart docker >/dev/null 2>&1 || true
    fi
    echo "防火墙初始化完成。"
}

allow_all_ports() {
    if [ "$FIREWALL_MODE" = "nftables" ]; then
        nft flush ruleset
        nft add table inet filter
        nft add chain inet filter input { type filter hook input priority 0 \; policy accept \; }
        nft add chain inet filter forward { type filter hook forward priority 0 \; policy accept \; }
        nft add chain inet filter output { type filter hook output priority 0 \; policy accept \; }
    else
        for cmd in iptables ip6tables; do
            $cmd -F INPUT 2>/dev/null
            $cmd -P INPUT ACCEPT
            $cmd -P FORWARD ACCEPT
            $cmd -P OUTPUT ACCEPT
        done
    fi
    save_rules
    if has_docker; then
        systemctl restart docker >/dev/null 2>&1 || true
    fi
}

show_rules() {
    echo -e "\n--- 当前规则 ---"
    if [ "$FIREWALL_MODE" = "nftables" ]; then
        nft -a list chain inet filter input
    else
        iptables -L INPUT -n --line-numbers
        echo -e "\n--- IPv6 ---"
        ip6tables -L INPUT -n --line-numbers
    fi
}

allow_port() {
    read -p "端口/范围 (80或8000-9000): " port_input
    read -p "协议: 1)TCP 2)UDP 3)ALL [默认1]: " choice
    local proto="tcp"
    [ "$choice" = "2" ] && proto="udp"
    [ "$choice" = "3" ] && proto="all"
    if [ "$proto" = "all" ]; then
        apply_rule tcp "$port_input" accept
        apply_rule udp "$port_input" accept
    else
        apply_rule "$proto" "$port_input" accept
    fi
    save_rules
}

block_port() {
    show_rules
    if [ "$FIREWALL_MODE" = "nftables" ]; then
        read -p "Handle 编号: " h
        nft delete rule inet filter input handle "$h"
    else
        read -p "IPv4 规则号: " n4
        [ -n "$n4" ] && iptables -D INPUT "$n4"
        read -p "IPv6 规则号: " n6
        [ -n "$n6" ] && ip6tables -D INPUT "$n6"
    fi
    save_rules
}

change_ssh_port() {
    read -p "新端口: " new_port
    apply_rule tcp "$new_port" accept
    sed -i '/^Port /d' /etc/ssh/sshd_config
    echo "Port $new_port" >> /etc/ssh/sshd_config
    systemctl restart sshd
    save_rules
}

detect_firewall
register_shortcut
while true; do
    echo -e "\n=== 智能防火墙管理 ($FIREWALL_MODE) ==="
    echo "1.白名单初始化 2.查看 3.放行 4.封锁 5.换SSH端口 6.全开放 7.手动保存 8.退出"
    read -p "操作: " choice
    case $choice in
        1) init_firewall ;;
        2) show_rules ;;
        3) allow_port ;;
        4) block_port ;;
        5) change_ssh_port ;;
        6) allow_all_ports ;;
        7) save_rules ;;
        8) exit 0 ;;
    esac
done
