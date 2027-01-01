#include "app/frame_pipeline.h"
int tg_frame_process(struct tg_frame_pipeline *p, const struct tg_frame_view *f)
{
    if (!p || !f) return -1;
    p->received++;
    if (!f->data || !f->captured_len || f->captured_len > f->wire_len ||
        (p->enforce && !p->inline_mode) ||
        (p->inline_mode && (!p->send || !p->inspect || p->ports[0] == p->ports[1] ||
         f->captured_len != f->wire_len ||
         (f->ingress != p->ports[0] && f->ingress != p->ports[1])))) {
        p->rejected++;
        return -1;
    }
    enum tg_frame_action a = p->inspect ? p->inspect(p->context, f) : TG_FRAME_OBSERVE;
    if (a != TG_FRAME_PASS && a != TG_FRAME_DROP && a != TG_FRAME_OBSERVE) {
        p->rejected++;
        return -1;
    }
    if (a == TG_FRAME_DROP) {
        p->would_drop++;
        if (p->enforce) { p->dropped++; return 0; }
    }
    if (!p->inline_mode) { p->observed++; return 0; }
    unsigned peer = f->ingress == p->ports[0] ? p->ports[1] : p->ports[0];
    if (p->enforce && p->transform) {
        int rc=p->transform(p->context,peer,f);
        if(rc<0){++p->tx_errors;return -1;}
        if(rc>0){++p->transformed;return 0;}
    }
    if (p->send(p->context, peer, f)) { p->tx_errors++; return -1; }
    p->forwarded++;
    return 0;
}
