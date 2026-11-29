#!/usr/bin/perl
# Watch2Lox - network scan (started detached by worker.pl or the web UI).
# Scans the subnet, updates net.json and sends the network values to Loxone.
#
# Usage: netscan.pl [--full] [--quick]
#   --full   resend all network values afterwards
#   --quick  only presence (skip mDNS/SSDP/NetBIOS/ports), regardless of settings

use strict;
use warnings;
no warnings 'once';
use LoxBerry::System;
use LoxBerry::Log;

require "$lbpbindir/Watch2Lox.pm";
require "$lbpbindir/Watch2LoxNet.pm";

my %arg = map { s/^--//r => 1 } @ARGV;

my $log = LoxBerry::Log->new(
    name => 'netscan', filename => "$lbplogdir/netscan.log", append => 1, addtime => 1, stderr => 0,
);
truncate("$lbplogdir/netscan.log", 0) if -s "$lbplogdir/netscan.log" && -s _ > 500_000;
Watch2LoxNet::set_logger(sub { LOGDEB($_[0]); });

my $c = Watch2Lox::load_cfg();
$c->{global}{net_deep} = 0 if $arg{quick};

my ($ok, $r) = Watch2LoxNet::run_scan($c);
unless ($ok) { LOGWARN("Network scan not done: $r"); exit 0; }

my $net = Watch2Lox::load_json($Watch2Lox::NET_FILE, {});
my @new = grep { !Watch2Lox::dev_cfg($c, $_)->{known} } @{ $r->{new} };
LOGINF("Scan of $r->{cidr}: $r->{online} devices online, " . scalar(@new) . " new, $r->{duration} s");
for my $mac (@new) {
    my $d = $net->{devices}{$mac} or next;
    LOGWARN("NEW device: $d->{ip} $mac " . ($d->{vendor} || '-') . ' / ' . ($d->{desc} || '-') . ($d->{name} ? " '$d->{name}'" : ''));
}

my $s = Watch2Lox::net_udp($c, $arg{full} ? 1 : 0);
LOGINF("UDP sent: " . join(', ', map { "$_->[0]=$_->[1]" } @$s)) if @$s;
exit 0;
