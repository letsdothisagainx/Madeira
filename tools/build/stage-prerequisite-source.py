#!/usr/bin/env python3
from pathlib import Path
import sys
p=Path(sys.argv[1]);s=p.read_text()
a='static void ios_guest_log_mirror( int fd, const void *buffer, unsigned int length )'
assert s.count(a)==1
s=s.replace(a,'#include "prerequisite_source.h"\n\n'+a,1)
a='        dprintf( 2, "[guest-log] #%u tid=%04x %.*s%s\\n", serial + 1, (unsigned int)GetCurrentThreadId(),'
assert s.count(a)==1
s=s.replace(a,'        ios_prerequisite_source(fd,path,text+start,len,length);\n'+a,1)
p.write_text(s)
