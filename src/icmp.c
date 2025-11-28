#include "icmp.h"

#include "ip.h"
#include "net.h"

static int sent_index = 0;

/**
 * @brief 发送icmp响应
 *
 * @param req_buf 收到的icmp请求包
 * @param src_ip 源ip地址
 */
static void icmp_resp(buf_t *req_buf, uint8_t *src_ip) {
    // Step1: 初始化并封装数据
    buf_init(&txbuf, req_buf->len);
    // 数据部分直接拷贝来自接收的回显请求报文中的数据，以保证信息的一致性
    memcpy(txbuf.data + sizeof( icmp_hdr_t ), req_buf->data + sizeof( icmp_hdr_t ), req_buf->len - sizeof(icmp_hdr_t));
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)txbuf.data;
    icmp_hdr_t *req_hdr = (icmp_hdr_t *)req_buf->data;
    icmp_hdr->code = 0;
    icmp_hdr->id16 = req_hdr->id16;
    icmp_hdr->seq16 = req_hdr->seq16;
    icmp_hdr->type = ICMP_TYPE_ECHO_REPLY;
    // Step2: 填写校验和
    icmp_hdr->checksum16 = 0;
    icmp_hdr->checksum16 = checksum16((uint16_t *)icmp_hdr, req_buf->len);
    // Step3: 发送数据报
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
}

/**
 * @brief 处理一个收到的数据包
 *
 * @param buf 要处理的数据包
 * @param src_ip 源ip地址
 */
void icmp_in(buf_t *buf, uint8_t *src_ip) {
    // Step1: 报头检测
    if(buf->len < sizeof( icmp_hdr_t ))
        return;
    // Step2: 查看 ICMP 类型
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)buf->data;
    if (icmp_hdr->type == ICMP_TYPE_ECHO_REQUEST) // 只关注回显请求类型
        icmp_resp(buf,src_ip); // Step3: 回送回显应答
}

/**
 * @brief 发送icmp不可达
 *
 * @param recv_buf 收到的ip数据包
 * @param src_ip 源ip地址
 * @param code icmp code，协议不可达或端口不可达
 */
void icmp_unreachable(buf_t *recv_buf, uint8_t *src_ip, icmp_code_t code) {
    // Step1: 初始化并填写报头
    buf_init(&txbuf, sizeof(icmp_hdr_t)+sizeof(ip_hdr_t)+8);
    icmp_hdr_t *icmp_hdr = (icmp_hdr_t *)txbuf.data;
    // Step2: 填写数据与校验和
    memcpy(txbuf.data + sizeof(icmp_hdr_t), recv_buf->data, sizeof(ip_hdr_t) + 8);
    icmp_hdr->id16 = 0;
    icmp_hdr->code = code;
    icmp_hdr->seq16 = sent_index;
    icmp_hdr->type = ICMP_TYPE_UNREACH;
    icmp_hdr->checksum16 = 0;
    icmp_hdr->checksum16 = checksum16((uint16_t *)icmp_hdr, sizeof(icmp_hdr_t)+sizeof(ip_hdr_t)+8);
    // Step3: 发送数据报
    ip_out(&txbuf, src_ip, NET_PROTOCOL_ICMP);
    ++ sent_index;
}

/**
 * @brief 初始化icmp协议
 *
 */
void icmp_init() {
    net_add_protocol(NET_PROTOCOL_ICMP, icmp_in);
}