#include "arp.h"

#include "ethernet.h"
#include "net.h"

#include <stdio.h>
#include <string.h>
/**
 * @brief 初始的arp包
 *
 */
static const arp_pkt_t arp_init_pkt = {
    .hw_type16 = swap16(ARP_HW_ETHER),
    .pro_type16 = swap16(NET_PROTOCOL_IP),
    .hw_len = NET_MAC_LEN,
    .pro_len = NET_IP_LEN,
    .sender_ip = NET_IF_IP,
    .sender_mac = NET_IF_MAC,
    .target_mac = {0}};

/**
 * @brief arp地址转换表，<ip,mac>的容器
 *
 */
map_t arp_table;

/**
 * @brief arp buffer，<ip,buf_t>的容器
 *
 */
map_t arp_buf;

/**
 * @brief 打印一条arp表项
 *
 * @param ip 表项的ip地址
 * @param mac 表项的mac地址
 * @param timestamp 表项的更新时间
 */
void arp_entry_print(void *ip, void *mac, time_t *timestamp) {
    printf("%s | %s | %s\n", iptos(ip), mactos(mac), timetos(*timestamp));
}

/**
 * @brief 打印整个arp表
 *
 */
void arp_print() {
    printf("===ARP TABLE BEGIN===\n");
    map_foreach(&arp_table, arp_entry_print);
    printf("===ARP TABLE  END ===\n");
}

/**
 * @brief 发送一个arp请求
 *
 * @param target_ip 想要知道的目标的ip地址
 */
void arp_req(uint8_t *target_ip) {
    // Step1: 初始化缓冲区
    buf_init(&txbuf, sizeof( arp_pkt_t ));
    // Step2: 填写 ARP 报头
    memcpy(txbuf.data, &arp_init_pkt, sizeof( arp_pkt_t )); // 初始的 arp 包
    arp_pkt_t *txbuf_arp = (arp_pkt_t *)txbuf.data;
    memcpy(txbuf_arp->target_ip, target_ip, NET_IP_LEN);
    memcpy(txbuf_arp->target_mac, ether_broadcast_mac, NET_MAC_LEN);
    // Step3: 设置操作类型
    txbuf_arp->opcode16 = swap16( ARP_REQUEST );
    // Step4: 发送 ARP 报文
    ethernet_out((buf_t *)&txbuf, ether_broadcast_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 发送一个arp响应
 *
 * @param target_ip 目标ip地址
 * @param target_mac 目标mac地址
 */
void arp_resp(uint8_t *target_ip, uint8_t *target_mac) {
    // Step1: 初始化缓冲区
    buf_init(&txbuf, sizeof( arp_pkt_t ));
    // Step2: 填写 ARP 报头首部
    memcpy(txbuf.data, &arp_init_pkt, sizeof( arp_pkt_t ));
    arp_pkt_t *txbuf_arp = (arp_pkt_t *)txbuf.data;
    memcpy(txbuf_arp->target_ip, target_ip, NET_IP_LEN);
    memcpy(txbuf_arp->target_mac, target_mac, NET_MAC_LEN);
    txbuf_arp->opcode16 = swap16( ARP_REPLY );
    // Step3: 发送 ARP 报文
    ethernet_out(&txbuf, target_mac, NET_PROTOCOL_ARP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void arp_in(buf_t *buf, uint8_t *src_mac) {
    // Step1: 检查数据长度
    if (buf->len < sizeof( arp_pkt_t ))
        return ;
    // Step2: 报头检查, 查看报文是否完整
    arp_pkt_t *arp_pkt = (arp_pkt_t *)buf->data;
    if (arp_pkt->hw_type16 != swap16(ARP_HW_ETHER)) // ARP 报头的硬件类型
        return ;
    if (arp_pkt->pro_type16 != swap16(NET_PROTOCOL_IP)) // 上层协议类型
        return ;
    if (arp_pkt->hw_len != NET_MAC_LEN) // MAC 硬件地址长度
        return ;
    if (arp_pkt->pro_len != NET_IP_LEN) // IP 协议地址长度
        return ;
    if (arp_pkt->opcode16 != swap16( ARP_REPLY ) && arp_pkt->opcode16 != swap16( ARP_REQUEST )) // 操作类型
        return ;
    // Step3: 更新 ARP 表项
    map_set(&arp_table, arp_pkt->sender_ip, arp_pkt->sender_mac);
    // Step4: 查看缓存情况
    buf_t *sender_buf = (buf_t *)map_get(&arp_buf, arp_pkt->sender_ip);
    // 有缓存情况：说明 ARP 分组队列里面有待发送的数据包。
    // 即上一次调用 arp_out() 函数发送来自 IP 层的数据包时，由于没有找到对应的 MAC 地址而先发送了 ARP request 报文
    if (sender_buf != NULL) {
        ethernet_out((buf_t *)sender_buf, src_mac, NET_PROTOCOL_IP); 
        // 此时收到了该 request 的应答报文。此时，将缓存的数据包 arp_buf 发送给以太网层，
        map_delete(&arp_buf, arp_pkt->sender_ip);
        // 接着将这个缓存的数据包删除。
    }
    else {
    // 无缓存情况：还需要判断接收到的报文是否为 ARP_REQUEST 请求报文，并且该请求报文的 target_ip 是本机的 IP。
        if (arp_pkt->opcode16 == swap16( ARP_REQUEST )) {
            uint8_t my_ip[4] = NET_IF_IP;
            for (int i = 0; i < 4; ++ i)
                if (my_ip[i] != arp_pkt->target_ip[i])
                    return ;
            // 若是，则认为是请求本主机 MAC 地址的 ARP 请求报文，调用 arp_resp() 函数回应一个响应报文。
            arp_resp(arp_pkt->sender_ip, arp_pkt->sender_mac);
        }
    }
}

/**
 * @brief 处理一个要发送的数据包
 *
 * @param buf 要处理的数据包
 * @param ip 目标ip地址
 */
void arp_out(buf_t *buf, uint8_t *ip) {
    // Step1: 查找 ARP 表
    uint8_t *target_mac = map_get(&arp_table, ip);
    // Step2: 找到对应 MAC 地址
    if (target_mac != NULL) {
        // 若能找到该 IP 地址对应的 MAC 地址，
        // 则将数据包直接发送给以太网层，即调用 ethernet_out 函数将数据包发出。
        ethernet_out(buf, target_mac, NET_PROTOCOL_IP);
        return ;
    }
    // Step3: 未找到对应 MAC 地址：
    else {
        // 若未找到对应的 MAC 地址，需进一步判断 arp_buf 中是否已经有包。
        buf_t *sent_buf = map_get(&arp_buf, ip);
        // 若没有包，则调用 map_set() 函数将来自 IP 层的数据包缓存到 arp_buf 中
        if (sent_buf == NULL) {
            map_set(&arp_buf, ip, buf);
            arp_req( ip ); // 然后调用 arp_req() 函数，发送一个请求目标 IP 地址对应的 MAC 地址的 ARP request 报文
        }
        // 若有包，说明正在等待该 IP 回应 ARP 请求，此时不能再发送 ARP 请求
    }
}

/**
 * @brief 初始化arp协议
 *
 */
void arp_init() {
    // Step1: 调用 map_init() 函数，对用于存储 IP 地址和 MAC 地址的 ARP 表 arp_table 进行初始化，并将超时时间设置为 ARP_TIMEOUT_SEC。
    map_init(&arp_table, NET_IP_LEN, NET_MAC_LEN, 0, ARP_TIMEOUT_SEC, NULL, NULL);
    // Step2: 再次调用 map_init() 函数，初始化用于缓存来自 IP 层数据包的缓存区，并将超时时间设置为 ARP_MIN_INTERVAL。
    // 这个缓冲区用来临时存放待发送的 IP 数据包，直到 ARP 响应到达
    map_init(&arp_buf, NET_IP_LEN, sizeof(buf_t), 0, ARP_MIN_INTERVAL, NULL, buf_copy);
    // Step3: 调用 net_add_protocol() 函数，添加键值对，其中键为 NET_PROTOCOL_ARP，值为 arp_in。
    // 将 ARP 协议注册到操作系统的网络协议栈中
    net_add_protocol(NET_PROTOCOL_ARP, arp_in);
    // Step4: 在初始化阶段（系统启用网卡时），需要向网络发送无回报 ARP 包（ARP announcement），
    // 也就是广播包，以此告知网络中其他设备本机的 IP 地址和 MAC 地址。在实验代码中，通过调用 arp_req() 函数来发送该无回报 ARP 包。
    arp_req(net_if_ip);
}