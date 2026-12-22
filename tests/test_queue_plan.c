#include "app/queue_plan.h"
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d\n",__LINE__); return 1; } } while(0)
int main(void)
{
    int nodes[] = {0,1}, cores[] = {1,0,1,0}, a[4];
    CHECK(tg_plan(nodes,2,2,cores,4,false,a)==0);
    CHECK(a[0]==1 && a[1]==3 && a[2]==0 && a[3]==2);
    CHECK(tg_plan(nodes,2,2,cores,3,true,a)<0);
    CHECK(tg_plan(nodes,1,0,cores,4,false,a)<0);
    nodes[0] = -1;
    CHECK(tg_plan(nodes,2,2,cores,4,false,a)<0);
    CHECK(tg_plan(nodes,2,2,cores,4,true,a)==0);
    CHECK(a[0]==1 && a[1]==3 && a[2]==0 && a[3]==2);
    nodes[0] = 1;
    CHECK(tg_plan(nodes,2,2,cores,4,false,a)<0);
    CHECK(tg_plan(nodes,1,2,cores,4,false,a)==0);
    return 0;
}
