#!/usr/bin/env python3
"""Normal thread/key ownership; never fault or run guest instructions."""
from pathlib import Path
import os,re,subprocess,tempfile
r=Path(__file__).resolve().parents[2]
s=(r/'app/Madeira/WineProcessBridge.m').read_text()
a=s.index('static void madeira_clear_wine_thread_teb(');b=s.index('\n}',a)+2
body=s[a:b]
assert '275 * 8' not in s and 'TPIDRRO_EL0' not in body
recorder=(r/'app/Madeira/RunEvidence.swift').read_text()
assert 'ISO8601DateFormatter' not in recorder
assert 'receivedUnixSeconds' in recorder and 'wallUnixSeconds' in recorder
with tempfile.TemporaryDirectory(prefix='ordinary-exit-key-') as d:
 p=Path(d);(p/'check.c').write_text('''#include <pthread.h>
#include <stdlib.h>
#include <stdio.h>
pthread_key_t ios_teb_tls_key;int ios_teb_tls_key_created;
'''+body+'''
static void *normal_thread(void *unused) {
 pthread_key_t foreign[32];
 for(unsigned i=0;i<32;i++){if(pthread_key_create(&foreign[i],NULL))return (void *)1;pthread_setspecific(foreign[i],(void *)(unsigned long)(i+1));}
 if(pthread_key_create(&ios_teb_tls_key,NULL))return (void *)2;
 ios_teb_tls_key_created=1;pthread_setspecific(ios_teb_tls_key,(void *)123);
 madeira_clear_wine_thread_teb();if(pthread_getspecific(ios_teb_tls_key))return (void *)3;
 for(unsigned i=0;i<32;i++){if(pthread_getspecific(foreign[i])!=(void *)(unsigned long)(i+1))return (void *)4;pthread_key_delete(foreign[i]);}
 pthread_key_delete(ios_teb_tls_key);ios_teb_tls_key_created=0;
 madeira_clear_wine_thread_teb();return NULL;
}
int main(void){pthread_t t;void *result;if(pthread_create(&t,NULL,normal_thread,NULL)||pthread_join(t,&result)||result)return 1;
 puts("PASS actual root exit helper clears only the allocated Wine key; foreign keys remain intact; ordinary thread joins");return 0;}
''')
 subprocess.run([os.getenv('CC','cc'),'-std=c11','-Wall','-Wextra','-Wno-unused-parameter','-pthread',str(p/'check.c'),'-o',str(p/'check')],check=True)
 subprocess.run([str(p/'check')],check=True)
print('PASS recorder live path contains numeric wall/monotonic timestamps and no locale formatter construction; actual Swift post-exit/export exercise in check-run-evidence.py')
