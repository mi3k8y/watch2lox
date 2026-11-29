#!/bin/bash
# Back up configuration and state before LoxBerry replaces the plugin folders.
PDIR=$3
BK=$LBHOMEDIR/data/system/tmp/${PDIR}_upgrade
rm -rf "$BK"; mkdir -p "$BK/config" "$BK/data"
cp -p $LBPCONFIG/$PDIR/*.json "$BK/config/" 2>/dev/null
cp -p $LBPDATA/$PDIR/*.json $LBPDATA/$PDIR/oui.txt.gz "$BK/data/" 2>/dev/null
echo "<INFO> Backed up: $(ls $BK/config $BK/data 2>/dev/null | grep -v : | tr '\n' ' ') to $BK"
exit 0
