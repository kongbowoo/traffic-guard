#include "app/packet_socket.h"
#include <errno.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>
#include <sys/socket.h>
int tg_packet_socket_open(struct tg_packet_socket *s, const char *name)
{
    if (!s || !name) { errno=EINVAL; return -1; }
    s->fd=-1; s->ifindex=if_nametoindex(name);
    if (!s->ifindex) return -1;
    int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd<0) return -1;
    int one=1;
    struct sockaddr_ll addr={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),
                             .sll_ifindex=(int)s->ifindex};
    if (setsockopt(fd,SOL_PACKET,PACKET_IGNORE_OUTGOING,&one,sizeof one)<0 ||
        bind(fd,(struct sockaddr *)&addr,sizeof addr)<0) {
        int saved=errno; close(fd); errno=saved; return -1;
    }
    s->fd=fd; return 0;
}
void tg_packet_socket_close(struct tg_packet_socket *s)
{
    if (s && s->fd>=0) { close(s->fd); s->fd=-1; }
}
int tg_packet_socket_receive(struct tg_packet_socket *s,uint8_t *buf,size_t cap,
                             struct tg_frame_view *f)
{
    if (!s || s->fd<0 || !buf || !cap || !f) { errno=EINVAL; return -1; }
    struct sockaddr_ll addr={0};
    socklen_t len=sizeof addr;
    ssize_t n=recvfrom(s->fd,buf,cap,MSG_TRUNC,(struct sockaddr *)&addr,&len);
    if (n<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ? 0 : -1;
    if (!n || addr.sll_pkttype==PACKET_OUTGOING || addr.sll_ifindex!=(int)s->ifindex) return 0;
    *f=(struct tg_frame_view){buf,(size_t)n<cap?(size_t)n:cap,(size_t)n,s->ifindex};
    return 1;
}
