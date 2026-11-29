#!/bin/bash
PDIR=$3
BK=$LBHOMEDIR/data/system/tmp/${PDIR}_upgrade
if [ -d "$BK" ]; then
  mkdir -p $LBPCONFIG/$PDIR $LBPDATA/$PDIR
  cp -p "$BK"/config/*.json $LBPCONFIG/$PDIR/ 2>/dev/null
  cp -p "$BK"/data/* $LBPDATA/$PDIR/ 2>/dev/null
  echo "<OK> Restored configuration: $(ls $LBPCONFIG/$PDIR | tr '\n' ' ')"
  rm -rf "$BK"
else
  echo "<WARNING> No backup found in $BK - configuration starts empty."
fi
chmod 600 $LBPCONFIG/$PDIR/watch2lox.json 2>/dev/null
chmod 755 $LBPBIN/$PDIR/worker.pl $LBPBIN/$PDIR/netscan.pl $LBPBIN/$PDIR/healthcheck $LBHOMEDIR/webfrontend/htmlauth/plugins/$PDIR/index.cgi
exit 0
