#include "ip.h"

#include "arp.h"
#include "ethernet.h"
#include "icmp.h"
#include "net.h"

# define IP_MTU 1500
static int sent_index = 0;

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_mac 源mac地址
 */
void ip_in(buf_t *buf, uint8_t *src_mac) {
    // Step1: 检查数据包长度
    if (buf->len < sizeof( ip_hdr_t ))
        return ;
    // Step2: 进行报头检测
    ip_hdr_t *ip_hdr = (ip_hdr_t *)buf->data;
    if (ip_hdr->version != IP_VERSION_4) // IP 头部的版本号是否为 IPv4
        return ;
    if (swap16(ip_hdr->total_len16) > buf->len) // 总长度字段是否小于或等于收到的数据包长度
        return ;
    // Step3: 校验头部校验和
    uint16_t sum16Temp = ip_hdr->hdr_checksum16;
    ip_hdr->hdr_checksum16 = 0; // 先把 IP 头部的头部校验和字段用其他变量保存起来，接着将该头部校验和字段置为 0。
    uint16_t sum16Check = checksum16((uint16_t *)ip_hdr, sizeof( ip_hdr_t ));
    if (sum16Temp != sum16Check)
        return ;
    // 调用 checksum16 函数来计算头部校验和，将计算结果与 IP 头部原本的首部校验和字段进行对比。
    // 若不一致，说明数据包在传输过程中可能出现损坏，将其丢弃；若一致，则再将该头部校验和字段恢复成原来的值。
    // Step4: 对比目的 IP 地址
    for (int i = 0; i < 4; ++ i)
        if (ip_hdr->dst_ip[i] != net_if_ip[i])
            return ;
    // Step5: 去除填充字段
    buf_remove_padding(buf, buf->len - swap16(ip_hdr->total_len16));
    // Step6: 去掉 IP 报头
    buf_remove_header(buf, sizeof( ip_hdr_t ));
    // Step7: 向上层传递数据包
    if (net_in(buf, ip_hdr->protocol, ip_hdr->src_ip) == -1) { // 遇到不能识别的协议类型
        printf("icmp_unreachable\n");
        buf_add_header(buf, sizeof( ip_hdr_t ));
        icmp_unreachable(buf, ip_hdr->src_ip, ICMP_CODE_PROTOCOL_UNREACH);
    }
}
/**
 * @brief 处理一个要发送的ip分片
 *
 * @param buf 要发送的分片
 * @param ip 目标ip地址
 * @param protocol 上层协议
 * @param id 数据包id
 * @param offset 分片offset，必须被8整除
 * @param mf 分片mf标志，是否有下一个分片
 */
void ip_fragment_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol, int id, uint16_t offset, int mf) {
    // Step1: 增加头部缓存空间
    buf_add_header(buf, sizeof( ip_hdr_t ));
    // Step2: 填写头部字段
    ip_hdr_t *buf_hdr = (ip_hdr_t *)buf->data;
    buf_hdr->version = IP_VERSION_4;
    buf_hdr->hdr_len = sizeof( ip_hdr_t ) / IP_HDR_LEN_PER_BYTE; // IP 头部长度字段的单位不是字节，而是 32 位字
    buf_hdr->tos = 0;
    buf_hdr->total_len16 = swap16( buf->len );
    buf_hdr->id16 = swap16( id );
    buf_hdr->flags_fragment16 = swap16((mf ? IP_MORE_FRAGMENT : 0) | (offset / IP_HDR_OFFSET_PER_BYTE));
    buf_hdr->ttl = IP_DEFALUT_TTL;
    buf_hdr->protocol = protocol;
    memcpy(buf_hdr->dst_ip, ip, NET_IP_LEN);
    memcpy(buf_hdr->src_ip, net_if_ip, NET_IP_LEN);
    // Step3: 计算并填写校验和
    buf_hdr->hdr_checksum16 = 0;
    buf_hdr->hdr_checksum16 = checksum16((uint16_t *)buf_hdr, buf_hdr->hdr_len * IP_HDR_LEN_PER_BYTE);
    // Step4: 发送数据
    arp_out(buf, buf_hdr->dst_ip);
}

/**
 * @brief 处理一个要发送的ip数据包
 *
 * @param buf 要处理的包
 * @param ip 目标ip地址
 * @param protocol 上层协议
 */
void ip_out(buf_t *buf, uint8_t *ip, net_protocol_t protocol) {
    // Step1: 检查数据报包长
    if (buf->len <= IP_MTU - sizeof( ip_hdr_t )) {
        // 若数据报包长没有超过 IP 协议最大负载包长，则直接调用 ip_fragment_out() 函数发送出去
        ip_fragment_out(buf, ip, protocol, sent_index, 0, 0);
    }
    else { // Step2: 分片处理
        int offset = 0;
        while (buf->len > IP_MTU - sizeof( ip_hdr_t )) {
            uint32_t lenTemp = buf->len;
            buf->len = IP_MTU - sizeof( ip_hdr_t );
            ip_fragment_out(buf, ip, protocol, sent_index, offset, lenTemp != buf->len);
            offset += IP_MTU - sizeof( ip_hdr_t );
            buf->len = lenTemp + sizeof( ip_hdr_t ); // ip_fragment_out 发送时会加上 ip 报头
            buf_remove_header(buf, IP_MTU);
        }
        if (buf->len > 0) {
            ip_fragment_out(buf, ip, protocol, sent_index, offset, 0);
        }
    }
    ++ sent_index;
}

/**
 * @brief 初始化ip协议
 *
 */
void ip_init() {
    net_add_protocol(NET_PROTOCOL_IP, ip_in);
}