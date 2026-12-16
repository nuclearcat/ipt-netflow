#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check worker counter exclusion and packet/flow sampling statistics."""
from pathlib import Path
import os
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
header = (root / 'ipt_NETFLOW.h').read_text()
source = (root / 'ipt_NETFLOW.c').read_text()
sampler = source.index('static bool sample_flow(')
fields = source.index('case samplingSize:')
start = header.index('#define NETFLOW_STAT_INC(')
end = header.index('#define NETFLOW_STAT_READ(', start)
code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
typedef uint64_t ktime_t;
static int bh_depth,checks;
static uint64_t clock_now;
struct duration {uint64_t first,last;};
struct stats {uint64_t packets,bytes,pkts_observed,pkts_selected;struct duration lost;} stats;
static struct stats *get_stats(void) {assert(bh_depth);checks++;return &stats;}
#define __get_cpu_var(x) (*get_stats())
#define first_tv64 first
#define local_bh_disable() (++bh_depth)
#define local_bh_enable() (--bh_depth)
#define ktime_get_real() (++clock_now)
struct ipt_netflow {unsigned nr_packets,sampler_count;};
enum { SAMPLER_DETERMINISTIC=1, SAMPLER_RANDOM, SAMPLER_HASH };
static int flows_observed,flows_selected,random_val;
#define atomic64_inc(p) (++*(p))
#define get_sampler_interval() 4
#define prandom_u32_max(n) random_val
'''
code += header[start:end] + source[sampler:source.index('\n#endif', sampler)] + r'''
enum {samplingSize,samplingFlowInterval,samplingFlowSpacing,samplingPopulation,
      FLOW_SAMPLER_RANDOM_INTERVAL};
#define put_unaligned_be16(v,p) (*(p)=(v))
static unsigned sampling_field(int type) {
 unsigned field=0,*ptr=&field;
 switch(type) {
''' + source[fields:source.index('case selectorIDTotalFlowsObserved:', fields)] + r'''
 }
 return field;
}
int main(void) {
 NETFLOW_STAT_INC_ATOMIC(packets);assert(stats.packets==1 && !bh_depth);
 NETFLOW_STAT_ADD_ATOMIC(bytes,1ULL<<40);assert(stats.bytes==(1ULL<<40) && !bh_depth);
 NETFLOW_STAT_TS_ATOMIC(lost);assert(stats.lost.first==1 && stats.lost.last==1 && !bh_depth);
 NETFLOW_STAT_TS_ATOMIC(lost);assert(stats.lost.first==1 && stats.lost.last==2 && !bh_depth);
 bh_depth=1;NETFLOW_STAT_ADD_ATOMIC(packets,2);assert(stats.packets==3 && bh_depth==1);
 assert(checks>0);
 bh_depth=0;
 /* The packet path already counted the selected hash flow's five packets. */
 struct ipt_netflow flow={.nr_packets=5};
 stats.pkts_observed=9;stats.pkts_selected=5;
 assert(sample_flow(&flow,SAMPLER_HASH));
 assert(flows_observed==0 && flows_selected==1);
 assert(stats.pkts_observed==9 && stats.pkts_selected==5);
 flows_observed=flows_selected=stats.pkts_observed=stats.pkts_selected=0;
 for(flow.sampler_count=1;flow.sampler_count<=8;flow.sampler_count++)
  assert(sample_flow(&flow,SAMPLER_DETERMINISTIC)==(flow.sampler_count%4==0));
 assert(flows_observed==8 && flows_selected==2);
 assert(stats.pkts_observed==40 && stats.pkts_selected==10);
 random_val=1;assert(!sample_flow(&flow,SAMPLER_RANDOM));
 random_val=0;assert(sample_flow(&flow,SAMPLER_RANDOM));
 assert(flows_observed==10 && flows_selected==3);
 assert(stats.pkts_observed==50 && stats.pkts_selected==15 && !bh_depth);
 assert(sampling_field(samplingFlowInterval)==1 && sampling_field(samplingFlowSpacing)==3);
 assert(sampling_field(samplingPopulation)==4 && sampling_field(FLOW_SAMPLER_RANDOM_INTERVAL)==4);
 puts("per-CPU worker statistics and sampling checks passed");
}
'''
with tempfile.TemporaryDirectory(prefix='ipt-netflow-test-') as tmp:
    path = Path(tmp)
    (path / 'stats.c').write_text(code)
    subprocess.run(['gcc', '-g', '-O1', '-fsanitize=address,undefined',
                    str(path / 'stats.c'), '-o', str(path / 'test')], check=True)
    subprocess.run([str(path / 'test')], check=True,
                   env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
