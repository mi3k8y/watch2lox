#!/usr/bin/perl
# Watch2Lox - worker, called every minute by cron.
#  1. Every <token_interval_min>: checks the token sources of other plugins.
#  2. Every <health_interval_min>: runs LoxBerry's own healthcheck.pl and reads system values.
#  3. Every <net_interval_min>: starts the network scan (netscan.pl, detached).
#  4. Sends UDP to the Miniserver ONLY when a value changes.
#
# Usage: worker.pl                 normal cron run
#        worker.pl --force         everything now, resend every value
#        worker.pl --tokens        token check now
#        worker.pl --health        healthcheck now
#        worker.pl --net           start a network scan now
#        --wait                    wait for a running worker instead of skipping

use strict;
use warnings;
no warnings 'once';
use Fcntl qw(:flock);
use POSIX qw(setsid);
use LoxBerry::System;
use LoxBerry::Log;

require "$lbpbindir/Watch2Lox.pm";

my %arg = map { s/^--//r => 1 } @ARGV;
my $force = $arg{force} ? 1 : 0;

my $log = LoxBerry::Log->new(
    name => 'worker', filename => "$lbplogdir/worker.log", append => 1, addtime => 1, stderr => 0,
);
truncate("$lbplogdir/worker.log", 0) if -s "$lbplogdir/worker.log" && -s _ > 1_000_000;

# The healthcheck can take a while - never run two workers at the same time.
open(my $wl, '>>', $Watch2Lox::WORK_LOCK) or exit 1;
# Cron skips a run while another is busy; the web UI (--wait) waits for it.
exit 0 unless flock($wl, $arg{wait} ? LOCK_EX : LOCK_EX | LOCK_NB);

my $c   = Watch2Lox::load_cfg();
my $g   = $c->{global};
my $now = time();
if (open(my $hb, '>', "$lbplogdir/worker.heartbeat")) { print $hb $now; close $hb; }

my $st0    = Watch2Lox::read_state();
my $resend = 3600 * ($g->{resend_hours} || 0);
my $full   = $force || ($resend && $now - ($st0->{meta}{last_full_send} // 0) >= $resend) ? 1 : 0;
my @udp;
# summary: one value for all tokens, one for the whole healthcheck (fewer Loxone inputs)
my $detail = ($g->{lox_mode} // 'summary') eq 'detail' ? 1 : 0;
my @notes;   # [title, message, is_error]

# -- 1. tokens --------------------------------------------------------------------
my $do_tok = $force || $arg{tokens} || $full
          || ($now - ($st0->{meta}{last_tokens} // 0) >= 60 * ($g->{token_interval_min} || 5) - 5);
if ($do_tok) {
    my %res;
    for my $t (@{ $c->{tokens} }) { $res{ $t->{id} } = Watch2Lox::check_token($t, $now) if $t->{enabled}; }
    Watch2Lox::with_state(sub {
        my ($st) = @_;
        $st->{meta}{last_tokens} = $now;
        my $sent = $st->{meta}{tok_sent} ||= {};
        my $n = 0;
        for my $t (@{ $c->{tokens} }) {
            my $r = $res{ $t->{id} };
            unless ($r) { delete $st->{tokens}{ $t->{id} }; next; }
            my $old = $st->{tokens}{ $t->{id} } || {};
            if (($old->{state} // 0) != $r->{state}) {
                my $txt = "Token '$t->{name}': $Watch2Lox::STATE_TEXT[$r->{state}] - $r->{detail}";
                if ($r->{state}) { LOGWARN($txt); } else { LOGOK($txt); }
                $r->{since} = $now;
                # notify on a new problem and on recovery (not when a fresh source starts OK)
                push @notes, [ 'tokens', ($r->{state} ? "Token not OK - $t->{name}: $Watch2Lox::STATE_TEXT[$r->{state}] ($r->{detail})"
                                                      : "Token OK again - $t->{name}"), ($r->{state} ? 1 : 0) ]
                    if $g->{notify_tokens} && (defined $old->{state} || $r->{state});
            } else { $r->{since} = $old->{since} // $now; }
            $r->{checked} = $now;
            $st->{tokens}{ $t->{id} } = $r;
            $n++ if $r->{state};
            Watch2Lox::queue_changed(\@udp, $sent, "token.$t->{id}.state", $r->{state}, $full, 1) if $detail;
        }
        my %ids = map { $_->{id} => 1 } @{ $c->{tokens} };
        delete $st->{tokens}{$_} for grep { !$ids{$_} } keys %{ $st->{tokens} };
        Watch2Lox::queue_changed(\@udp, $sent, 'token.problem_count', $n, $full, 0);
    });
}

# -- 2. LoxBerry health -----------------------------------------------------------
my $do_hc = $g->{health_enable} && ($force || $arg{health}
          || ($now - ($st0->{health}{ran} // 0) >= 60 * ($g->{health_interval_min} || 15) - 5));
if ($do_hc) {
    my ($ok, $checks, $err) = Watch2Lox::run_healthcheck();
    my $m = $g->{health_metrics} ? Watch2Lox::metrics() : {};
    Watch2Lox::with_state(sub {
        my ($st) = @_;
        my $h = $st->{health};
        my $sent = $st->{meta}{hc_sent} ||= {};
        $h->{ran} = $now;
        $h->{metrics} = $m;
        if (!$ok) {
            LOGERR("Healthcheck failed: $err") if ($h->{error} // '') ne $err;
            $h->{error} = $err;
            Watch2Lox::queue_changed(\@udp, $sent, 'health.worst', 3, $full, 0);
        } else {
            $h->{error} = '';
            my %old = map { $_->{key} => $_->{code} } @{ $h->{checks} || [] };
            my ($e, $w, $worst) = (0, 0, 0);
            for my $k (@$checks) {
                $e++ if $k->{code} == 2;
                $w++ if $k->{code} == 1;
                $worst = $k->{code} if $k->{code} > $worst && $k->{code} < 3;
                if (defined $old{ $k->{key} } && $old{ $k->{key} } != $k->{code}) {
                    my $t = "Health '$k->{title}': $Watch2Lox::HEALTH_TEXT[$k->{code}] - $k->{result}";
                    if ($k->{code} == 0) { LOGOK($t); } else { LOGWARN($t); }
                }
                Watch2Lox::queue_changed(\@udp, $sent, "health.$k->{key}", $k->{code}, $full, 1) if $detail;
            }
            $h->{checks} = $checks;
            $h->{errors} = $e; $h->{warnings} = $w;
            if ($detail) {
                Watch2Lox::queue_changed(\@udp, $sent, 'health.errors', $e, $full, 0);
                Watch2Lox::queue_changed(\@udp, $sent, 'health.warnings', $w, $full, 0);
            }
            my $prev = $h->{worst};
            Watch2Lox::queue_changed(\@udp, $sent, 'health.worst', $worst, $full, 0);
            $h->{worst} = $worst;
            if ($g->{notify_health} && defined $prev && $prev != $worst && ($worst == 2 || $prev == 2)) {
                my @bad = map { "$_->{title}: $_->{result}" } grep { $_->{code} == 2 } @$checks;
                push @notes, [ 'health', ($worst == 2 ? 'LoxBerry healthcheck ERROR - ' . join('; ', @bad) : 'LoxBerry healthcheck OK again'), ($worst == 2 ? 1 : 0) ];
            }
        }
        if ($detail) { for my $k (sort keys %$m) { Watch2Lox::queue_changed(\@udp, $sent, "health.$k", $m->{$k}, $full, 0); } }
    });
}

Watch2Lox::with_state(sub { $_[0]{meta}{last_full_send} = $now; }) if $full;

if (@udp) {
    my $n = Watch2Lox::udp_send($c, \@udp);
    if ($n) { LOGINF("UDP sent: " . join(', ', map { "$_->[0]=$_->[1]" } @udp)); }
    else    { LOGERR("UDP send failed - check Miniserver selection and UDP port"); }
}

# LoxBerry notifications (bell icon; forwarded by mail / MQTT if set up in LoxBerry)
for my $n (@notes) {
    eval { LoxBerry::Log::notify('watch2lox', $n->[0], $n->[1], $n->[2]); 1 } or LOGERR("Notification failed: $@");
}

# -- 3. network -------------------------------------------------------------------
if ($g->{net_enable}) {
    my $net  = Watch2Lox::load_json($Watch2Lox::NET_FILE, {});
    my $due  = $force || $arg{net} || ($now - ($net->{last_scan} // 0) >= 60 * ($g->{net_interval_min} || 15) - 5);
    if ($due) { start_netscan(); }
    elsif ($full) {
        my $s = Watch2Lox::net_udp($c, 1);
        LOGINF("UDP resent: " . join(', ', map { "$_->[0]=$_->[1]" } @$s)) if @$s;
    }
}

flock($wl, LOCK_UN);
close $wl;
exit 0;

sub start_netscan {
    my $pid = fork();
    return unless defined $pid;
    return if $pid;
    setsid();
    open(STDIN, '<', '/dev/null'); open(STDOUT, '>', '/dev/null'); open(STDERR, '>', '/dev/null');
    exec('/usr/bin/perl', "$lbpbindir/netscan.pl", ($full ? '--full' : ())) or POSIX::_exit(1);
}
