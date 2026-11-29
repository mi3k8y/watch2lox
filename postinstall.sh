#!/bin/bash
PDIR=$3
PVERSION=$4
chmod 755 $LBPBIN/$PDIR/worker.pl $LBPBIN/$PDIR/netscan.pl $LBPBIN/$PDIR/healthcheck
chmod 755 $LBHOMEDIR/webfrontend/htmlauth/plugins/$PDIR/index.cgi
chmod 755 $LBHOMEDIR/system/cron/cron.01min/$PDIR 2>/dev/null || true
mkdir -p $LBPDATA/$PDIR $LBPCONFIG/$PDIR
chmod 700 $LBPDATA/$PDIR
if [ -f "$LBPCONFIG/$PDIR/watch2lox.json" ]; then chmod 600 $LBPCONFIG/$PDIR/watch2lox.json; fi
echo "<OK> watch2lox $PVERSION installed. Open the plugin and use 'Detect token sources' on the Tokens tab."
exit 0
