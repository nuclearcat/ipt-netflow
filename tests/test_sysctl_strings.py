#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check serialized sysctl text access and parser error propagation."""
from pathlib import Path
import os
import re
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[1] / 'ipt_NETFLOW.c').read_text()
def function(name):
    return re.search(r'^static[^\n]*\b' + name + r'\([^;]*?\n\{.*?^\}', source, re.M | re.S).group()
code = r'''
#include <assert.h>
#include <ctype.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#define PROC_CTL_TABLE struct ctl_table
#define BEFORE2632(a,b)
#define __user
#define KERN_INFO ""
#define KERN_WARNING ""
#define printk(...) ((void)0)
struct ctl_table {void *data;};
typedef struct ctl_table ctl_table_no_const;
static pthread_mutex_t string_config_lock=PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int locked;
#define mutex_lock(p) do {pthread_mutex_lock(p);assert(!locked++);}while(0)
#define mutex_unlock(p) do {assert(locked--==1);pthread_mutex_unlock(p);}while(0)
static char destination_buf[256]="old",sampler_buf[128]="old",snmp_rules_buf[256]="old";
static int debug,ts_sampler_last,flows_observed,flows_selected;
static struct ipt_netflow_stat {int pkts_selected,pkts_observed;} stats;
#define per_cpu(s,c) stats
#define for_each_present_cpu(c) for(c=0;c<1;c++)
#define atomic64_set(p,v) (*(p)=(v))
#define AND_FLUSH 1
static int paused,flushes;
static void pause_scan_worker(void) {assert(locked);assert(!paused++);}
static void cont_scan_worker(void) {assert(paused--==1);}
static void destination_removeall(void) {assert(locked && paused);}
static void free_templates(void) {assert(locked && paused);}
static void netflow_scan_and_export(int f) {assert(locked && paused && f==AND_FLUSH);flushes++;}
static int parse(const char *s) {assert(locked);return !strcmp(s,"bad")?-EINVAL:!strcmp(s,"oom")?-ENOMEM:0;}
static int add_destinations(const char *s) {return parse(s);}
static int add_snmp_rules(char *s) {return parse(s);}
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
#define WRITE_ONCE(x,v) ((x)=(v))
#define ktime_get_real() 1
static struct {int first;} sampling_ts;
static int proc_dostring(struct ctl_table *ctl,int write,void *buffer,size_t *len,loff_t *pos) {
 assert(locked);
 if(write)memcpy(ctl->data,buffer,*len+1);
 else {size_t n=strlen(ctl->data);memcpy(buffer,ctl->data,n+1);*len=n;}
 return 0;
}
'''
code += source[source.index('#define SAMPLER_SHIFT'):source.index('\n#endif', source.index('struct sampling {'))] + '\n'
code += '\n'.join(function(n) for n in ('get_sampler_mode', 'sampler_mode_string',
                                       'parse_sampler', 'set_sampler', 'destination_procctl',
                                       'sampler_procctl', 'snmp_procctl'))
code += r'''
typedef int (*handler)(struct ctl_table *,int,void *,size_t *,loff_t *);
static handler handlers[]={destination_procctl,sampler_procctl,snmp_procctl};
static int set_text(handler fn,char *text) {
 struct ctl_table ctl={0};size_t len=strlen(text);loff_t pos=0;
 return fn(&ctl,1,text,&len,&pos);
}
static void *exercise(void *arg) {
 struct ctl_table ctl={0};
 for(int n=0;n<1000;n++)for(unsigned i=0;i<3;i++) {
  char text[256],*valid=i==1?"random:32":"valid";
  size_t len=sizeof(text);loff_t pos=0;
  assert(!set_text(handlers[i],valid));
  assert(!handlers[i](&ctl,0,text,&len,&pos));assert(!strcmp(text,valid));
 }
 return NULL;
}
int main(void) {
 char *buffers[]={destination_buf,sampler_buf,snmp_rules_buf};
 struct sampling next;
 assert(!parse_sampler("",&next) && !next.v32);
 assert(!parse_sampler("off",&next) && !next.v32);
 assert(!parse_sampler("none",&next) && !next.v32);
 for(unsigned i=0;i<3;i++) {
  assert(set_text(handlers[i],"bad")==-EINVAL);
  if(i!=1)assert(set_text(handlers[i],"oom")==-ENOMEM);
  assert(!strcmp(buffers[i],"old"));
 }
 assert(!flushes && !set_text(sampler_procctl,"D:4"));
 assert(flushes==1 && !strcmp(sampler_buf,"deterministic:4"));
 char *invalid[]={"bad:2","r","r:","r:1","r:16384","r:12abc","r:4294967302",
                  "random:-1","randombad:2",":2","oops","0abc",NULL};
 stats.pkts_selected=2;flows_observed=7;ts_sampler_last=8;
 for(int i=0;invalid[i];i++)assert(set_text(sampler_procctl,invalid[i])==-EINVAL);
 char big[sizeof(sampler_buf)+1];memset(big,'1',sizeof(big)-1);big[sizeof(big)-1]=0;
 assert(set_text(sampler_procctl,big)==-E2BIG);
 assert(!set_text(sampler_procctl,""));
 assert(flushes==1 && stats.pkts_selected==2 && flows_observed==7 && ts_sampler_last==8);
 assert(samp.mode==SAMPLER_DETERMINISTIC && samp.interval==4 && !strcmp(sampler_buf,"deterministic:4"));
 assert(!set_text(sampler_procctl,"rand:16383"));
 assert(flushes==2 && !stats.pkts_selected && !flows_observed && !ts_sampler_last);
 assert(!strcmp(sampler_buf,"random:16383"));
#ifdef SAMPLING_HASH
 assert(!set_text(sampler_procctl,"hash:2") && !strcmp(sampler_buf,"hash:2"));
#else
 assert(set_text(sampler_procctl,"hash:2")==-EINVAL && !strcmp(sampler_buf,"random:16383"));
#endif
 assert(!set_text(sampler_procctl,"0") && !*sampler_buf && !samp.v32);
 pthread_t threads[4];
 for(int i=0;i<4;i++)assert(!pthread_create(&threads[i],NULL,exercise,NULL));
 for(int i=0;i<4;i++)assert(!pthread_join(threads[i],NULL));
 puts("sysctl text locking and error checks passed");
}
'''
with tempfile.TemporaryDirectory(prefix='ipt-netflow-test-') as tmp:
    path = Path(tmp)
    (path / 'sysctl.c').write_text(code)
    for flags in ([], ['-DSAMPLING_HASH']):
        subprocess.run(['gcc', '-pthread', '-g', '-O1', '-fsanitize=address,undefined',
                        *flags, str(path / 'sysctl.c'), '-o', str(path / 'test')], check=True)
        subprocess.run([str(path / 'test')], check=True,
                       env=dict(os.environ, ASAN_OPTIONS='detect_leaks=0'))
