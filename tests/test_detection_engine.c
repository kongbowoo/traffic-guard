#include "security/detection.h"
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d failed\n", __LINE__); return 1; } } while (0)
static int evaluate(const ta_window *w, const void *cfg, ta_detection *r)
{
    r->risk = w->packets >= *(const uint64_t *)cfg ? TA_SUSPICIOUS : TA_NORMAL;
    r->reason = r->risk == TA_SUSPICIOUS ? 1 : 0;
    return 0;
}
static int fail(const ta_window *w, const void *cfg, ta_detection *r)
{ (void)w; (void)cfg; (void)r; return -1; }
int main(void)
{
    ta_engine e = {0};
    uint64_t threshold = 10;
    ta_window w = { .service_id=42, .start_ns=1, .end_ns=100, .packets=10 };
    ta_detection out[TA_DETECTOR_CAPACITY];
    size_t n = 99;
    CHECK(ta_evaluate_window(&e,&w,NULL,0,&n)==0 && n==0);
    CHECK(ta_register(&e,(ta_detector){1,evaluate,&threshold})==0);
    CHECK(ta_register(&e,(ta_detector){1,evaluate,&threshold})==-1);
    CHECK(ta_evaluate_window(&e,&w,out,0,&n)==-1 && n==0);
    CHECK(ta_evaluate_window(&e,&w,out,16,&n)==0 && n==1);
    CHECK(out[0].risk==TA_SUSPICIOUS && out[0].service_id==42 && out[0].detector_id==1);
    w.packets=9;
    CHECK(ta_evaluate_window(&e,&w,out,16,&n)==0 && out[0].risk==TA_NORMAL);
    w.initial_syn=10;
    CHECK(ta_evaluate_window(&e,&w,out,16,&n)==-1 && n==0);
    w.initial_syn=0;
    w.end_ns=w.start_ns;
    CHECK(ta_evaluate_window(&e,&w,out,16,&n)==-1);
    w.end_ns=100;
    CHECK(ta_register(&e,(ta_detector){2,fail,NULL})==0);
    CHECK(ta_evaluate_window(&e,&w,out,16,&n)==-2 && n==0);
    for (uint32_t i=3;i<=16;++i) CHECK(ta_register(&e,(ta_detector){i,evaluate,&threshold})==0);
    CHECK(ta_register(&e,(ta_detector){17,evaluate,&threshold})==-1);
    return 0;
}
