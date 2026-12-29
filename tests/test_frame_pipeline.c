#include "app/frame_pipeline.h"
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) abort(); } while (0)
struct fixture { enum tg_frame_action action; unsigned peer, sends; int fail; };
static enum tg_frame_action inspect(void *ctx, const struct tg_frame_view *f)
{ (void)f; return ((struct fixture *)ctx)->action; }
static int send_frame(void *ctx, unsigned peer, const struct tg_frame_view *f)
{ struct fixture *s=ctx; CHECK(f->captured_len==f->wire_len); s->peer=peer; s->sends++; return s->fail; }
int main(void)
{
    uint8_t bytes[64]={0};
    struct fixture s={.action=TG_FRAME_PASS};
    struct tg_frame_view f={bytes,sizeof bytes,sizeof bytes,1};
    struct tg_frame_pipeline p={.inline_mode=true,.ports={1,2},.inspect=inspect,.send=send_frame,.context=&s};
    CHECK(!tg_frame_process(&p,&f) && s.peer==2);
    f.ingress=2; CHECK(!tg_frame_process(&p,&f) && s.peer==1);
    s.action=TG_FRAME_DROP; CHECK(!tg_frame_process(&p,&f) && p.would_drop==1 && p.forwarded==3);
    p.enforce=true; CHECK(!tg_frame_process(&p,&f) && p.dropped==1 && s.sends==3);
    f.captured_len--; CHECK(tg_frame_process(&p,&f)==-1 && p.rejected==1);
    f.captured_len++; f.ingress=3; CHECK(tg_frame_process(&p,&f)==-1);
    f.ingress=1; s.action=TG_FRAME_PASS; s.fail=1; CHECK(tg_frame_process(&p,&f)==-1 && p.tx_errors==1);
    p.inline_mode=false; p.enforce=false; CHECK(!tg_frame_process(&p,&f) && p.observed==1 && s.sends==4);
    return 0;
}
