#!/usr/bin/perl
# Watch2Lox - shared library (configuration, state, UDP, token watchdog, LoxBerry health)
# Used by index.cgi (web UI), worker.pl (cron), netscan.pl and healthcheck.
# Network inventory functions live in Watch2LoxNet.pm.

package Watch2Lox;

use strict;
use warnings;
use JSON;
use Fcntl qw(:flock);
use IO::Socket::INET;
use POSIX qw(strftime);
use Time::Local qw(timegm timelocal);
use File::Basename qw(basename dirname);
use LoxBerry::System;

our $CFG_FILE   = "$lbpconfigdir/watch2lox.json";
our $STATE_FILE = "$lbpdatadir/state.json";
our $LOCK_FILE  = "$lbpdatadir/state.lock";
our $NET_FILE   = "$lbpdatadir/net.json";
our $NET_LOCK   = "$lbpdatadir/netscan.lock";
our $NET_STATUS = "$lbpdatadir/netscan.status";
our $WORK_LOCK  = "$lbpdatadir/worker.lock";

# Rule for every value sent to Loxone (except presence values, which are 1 = home):
# 0 = everything fine, so the default of a Virtual Input after a Miniserver
# restart never raises a false alarm.

my %DEFAULT_GLOBAL = (
    ms_no               => 1,
    udp_port            => 7089,
    udp_prefix          => 'watch2lox',
    resend_hours        => 0,
    lox_mode            => 'summary',
    notify_tokens       => 1,
    notify_health       => 0,
    token_interval_min  => 5,
    health_enable       => 1,
    health_interval_min => 15,
    health_metrics      => 1,
    net_enable          => 1,
    net_interval_min    => 15,
    net_cidr            => '',
    net_deep            => 1,
    net_miss_scans      => 2,
    net_prune_days      => 90,
    net_alert_new       => 1,
);

my %DEFAULT_TOKEN = (
    enabled     => 1,
    type        => 'json_expiry',
    path        => '',
    field       => 'expires_at',
    grace_min   => 10,
    warn_min    => 0,
    max_age_min => 120,
    pattern     => '',
    tail_lines  => 50,
    plugin      => '',
);

our @TOKEN_TYPES = (
    json_expiry => 'expiry time in a JSON file',
    file_age    => 'file must be rewritten regularly',
    log_pattern => 'error text in a log file',
);

our @STATE_TEXT = ('OK', 'NOT RENEWED', 'SOURCE MISSING', 'ERROR IN LOG');

# --------------------------------------------------------------------------
# JSON / config / state
# --------------------------------------------------------------------------

sub load_json {
    my ($f, $default) = @_;
    return $default unless -f $f;
    open(my $fh, '<', $f) or return $default;
    local $/; my $raw = <$fh>; close $fh;
    my $d = eval { JSON->new->utf8->relaxed->decode($raw) };
    return defined $d ? $d : $default;
}

sub save_json_atomic {
    my ($f, $d) = @_;
    my $tmp = "$f.tmp.$$";
    open(my $fh, '>', $tmp) or return 0;
    print $fh JSON->new->utf8->canonical(1)->pretty->encode($d);
    close $fh;
    return rename($tmp, $f) ? 1 : 0;
}

sub load_cfg {
    my $c = load_json($CFG_FILE, {});
    $c->{global}  ||= {};
    $c->{tokens}  ||= [];
    $c->{devices} ||= {};
    for my $k (keys %DEFAULT_GLOBAL) {
        $c->{global}{$k} = $DEFAULT_GLOBAL{$k} unless defined $c->{global}{$k};
    }
    for my $t (@{ $c->{tokens} }) {
        for my $k (keys %DEFAULT_TOKEN) { $t->{$k} = $DEFAULT_TOKEN{$k} unless defined $t->{$k}; }
    }
    return $c;
}

sub save_cfg {
    my ($c) = @_;
    my $ok = save_json_atomic($CFG_FILE, $c);
    chmod 0600, $CFG_FILE;
    return $ok;
}

sub find_token {
    my ($c, $id) = @_;
    for my $t (@{ $c->{tokens} }) { return $t if $t->{id} eq $id; }
    return undef;
}

sub read_state { return load_json($STATE_FILE, {}); }

# Locked read-modify-write of state.json (worker and web UI both write it).
sub with_state {
    my ($code) = @_;
    open(my $lk, '>>', $LOCK_FILE) or return;
    flock($lk, LOCK_EX);
    my $st = load_json($STATE_FILE, {});
    $st->{tokens} ||= {};
    $st->{health} ||= {};
    $st->{meta}   ||= {};
    my $ret = $code->($st);
    save_json_atomic($STATE_FILE, $st);
    flock($lk, LOCK_UN);
    close $lk;
    return $ret;
}

# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

sub slug {
    my ($s) = @_;
    $s = lc($s // '');
    $s =~ tr/\x{e1}\x{e4}\x{10d}\x{10f}\x{e9}\x{11b}\x{ed}\x{148}\x{f3}\x{f6}\x{159}\x{161}\x{165}\x{fa}\x{16f}\x{fc}\x{fd}\x{17e}/aacdeeinoorstuuuyz/;
    $s =~ s/[^a-z0-9]+//g;
    return $s;
}

sub html {
    my ($s) = @_;
    $s = '' unless defined $s;
    $s =~ s/&/&amp;/g; $s =~ s/</&lt;/g; $s =~ s/>/&gt;/g; $s =~ s/"/&quot;/g;
    return $s;
}

sub fmt_time {
    my ($t) = @_;
    return '-' unless $t;
    return strftime('%Y-%m-%d %H:%M', localtime($t));
}

sub fmt_dur {
    my ($s) = @_;
    return '-' unless defined $s;
    my $neg = $s < 0; $s = abs($s);
    my $t = $s >= 2 * 86400 ? sprintf('%.1f d', $s / 86400)
          : $s >= 3600      ? sprintf('%.1f h', $s / 3600)
          :                   sprintf('%d min', int($s / 60 + 0.5));
    return $neg ? "-$t" : $t;
}

sub lbhome { return $LoxBerry::System::lbhomedir // '/opt/loxberry'; }

# Turns a path relative to LoxBerry home into an absolute one.
sub abs_path_lb {
    my ($p) = @_;
    $p //= '';
    $p =~ s/^\s+|\s+$//g;
    return $p if $p =~ m{^/};
    return lbhome() . "/$p";
}

# --------------------------------------------------------------------------
# Loxone UDP
# --------------------------------------------------------------------------

sub ms_ip {
    my ($c) = @_;
    my %ms = LoxBerry::System::get_miniservers();
    my $no = $c->{global}{ms_no} || 1;
    return $ms{$no}{IPAddress} if $ms{$no} && $ms{$no}{IPAddress};
    for my $k (sort keys %ms) { return $ms{$k}{IPAddress} if $ms{$k}{IPAddress}; }
    return undef;
}

# Sends "prefix.key=value" datagrams. $pairs is an arrayref of [key, value].
sub udp_send {
    my ($c, $pairs) = @_;
    return 0 unless @$pairs;
    my $ip = ms_ip($c) or return 0;
    my $sock = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $c->{global}{udp_port}, Proto => 'udp')
        or return 0;
    my $pre = $c->{global}{udp_prefix};
    for my $p (@$pairs) { $sock->send("$pre.$p->[0]=$p->[1]"); }
    $sock->close;
    return scalar @$pairs;
}

# Change detection helper: pushes [key, value] onto @$out if the value differs
# from what was sent last time (or $full is set). $sent is a hashref in state.
sub queue_changed {
    my ($out, $sent, $key, $val, $full, $first_only_problems) = @_;
    my $prev = $sent->{$key};
    return if !$full && defined $prev && "$prev" eq "$val";
    # First run: only report problems, not a wall of zeros.
    push @$out, [$key, $val] if $full || defined $prev || !$first_only_problems || $val;
    $sent->{$key} = $val;
}

# --------------------------------------------------------------------------
# Token watchdog
# --------------------------------------------------------------------------

sub plugin_folders {
    my %f;
    for my $p (LoxBerry::System::get_plugins()) {
        $f{ $p->{PLUGINDB_FOLDER} } = $p->{PLUGINDB_TITLE} // $p->{PLUGINDB_NAME} // $p->{PLUGINDB_FOLDER} if $p->{PLUGINDB_FOLDER};
    }
    return \%f;
}

# Known token sources of other plugins. Only presets whose plugin is installed
# are offered. Grace times follow each plugin's own refresh cadence.
sub presets {
    my $h = lbhome();
    my @p = (
        { id => 'rituals', name => 'Rituals Genie - API token', plugin => 'rituals2lox', type => 'json_expiry',
          path => 'data/plugins/rituals2lox/token.json', field => 'expires_at', grace_min => 40,
          why => 'token-manager runs every 30 min and renews only after its 45 min TTL ran out - up to ~30 min overdue is normal' },
        { id => 'bmwaccess', name => 'BMW CarData - access token', plugin => 'bmw-cardata', type => 'file_age',
          path => 'data/plugins/bmw-cardata/accounts/*/tokens.json', max_age_min => 120,
          why => 'access token lives 60 min and is renewed every ~45 min by the 10-min cron; a file older than 2 h means renewal stopped' },
        { id => 'bmwrefresh', name => 'BMW CarData - refresh token', plugin => 'bmw-cardata', type => 'json_expiry',
          path => 'data/plugins/bmw-cardata/accounts/*/tokens.json', field => 'refresh_expires_at', grace_min => 0, warn_min => 3 * 1440,
          why => 'refresh token is valid 14 days and is renewed with every refresh; under 3 days left means re-authentication is needed soon' },
        { id => 'bmwlog', name => 'BMW CarData - refresh errors in log', plugin => 'bmw-cardata', type => 'log_pattern',
          path => 'log/plugins/bmw-cardata/token-refresh.log', pattern => 'Refresh token has expired|Token refresh failed|re-authenticate', tail_lines => 20,
          why => 'catches failed refreshes before the token actually runs out' },
        { id => 'instarcloud', name => 'INSTAR Cloud - session token', plugin => 'instar2lox', type => 'json_expiry',
          path => 'data/plugins/instar2lox/cloud_state.json', field => 'token_exp', grace_min => 15,
          why => 'cloud poller renews the ~2 h token 5 min before expiry (only relevant when Cloud AI is enabled)',
          only_if => sub { my $ic = load_json("$h/config/plugins/instar2lox/instar2lox.json", {}); return $ic->{global}{cloud_enable} ? 1 : 0; } },
    );
    return @p;
}

sub detect_presets {
    my ($c) = @_;
    my $inst = plugin_folders();
    my @out;
    for my $p (presets()) {
        next unless $inst->{ $p->{plugin} };
        next if find_token($c, $p->{id});
        if ($p->{only_if} && !$p->{only_if}->()) { next; }
        my %t = (%DEFAULT_TOKEN, %$p);
        delete $t{only_if};
        push @out, \%t;
    }
    return @out;
}

sub json_get {
    my ($d, $path) = @_;
    for my $k (split /\./, $path // '') {
        return undef unless defined $d;
        if (ref $d eq 'HASH')                       { $d = $d->{$k}; }
        elsif (ref $d eq 'ARRAY' && $k =~ /^\d+$/)  { $d = $d->[$k]; }
        else                                        { return undef; }
    }
    return $d;
}

# Epoch seconds from epoch s / epoch ms / ISO 8601 text. undef if not a time.
sub parse_time {
    my ($v) = @_;
    return undef unless defined $v && !ref $v;
    if ($v =~ /^\s*(\d+(?:\.\d+)?)\s*$/) {
        my $n = $1;
        return int($n / 1000) if $n > 1e12;
        return int($n)        if $n > 1e9;
        return undef;
    }
    if ($v =~ /^(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d)(?::(\d\d))?(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?$/) {
        my ($Y, $M, $D, $h, $m, $s, $z) = ($1, $2, $3, $4, $5, $6 // 0, $7);
        if (defined $z) {
            my $t = eval { timegm($s, $m, $h, $D, $M - 1, $Y) } // return undef;
            if ($z =~ /^([+-])(\d\d):?(\d\d)$/) { my $o = ($2 * 3600 + $3 * 60) * ($1 eq '+' ? 1 : -1); $t -= $o; }
            return $t;
        }
        return eval { timelocal($s, $m, $h, $D, $M - 1, $Y) };
    }
    return undef;
}

sub short_file {
    my ($f) = @_;
    my $h = lbhome();
    $f =~ s{^\Q$h\E/}{};
    return $f;
}

# Returns { state => 0..3, detail => text, left => seconds (json_expiry), age => seconds (file_age), files => [...] }
sub check_token {
    my ($t, $now) = @_;
    $now ||= time();
    my $pat = abs_path_lb($t->{path});
    my @files = grep { -f $_ } glob($pat);
    return { state => 2, detail => 'no file matches ' . short_file($pat), files => [] } unless @files;

    my @per;
    if ($t->{type} eq 'file_age') {
        my $lim = 60 * ($t->{max_age_min} || 120);
        for my $f (@files) {
            my $age = $now - (stat $f)[9];
            push @per, { file => short_file($f), age => $age, state => ($age > $lim ? 1 : 0),
                         detail => 'last rewritten ' . fmt_dur($age) . ' ago (limit ' . fmt_dur($lim) . ')' };
        }
    }
    elsif ($t->{type} eq 'log_pattern') {
        my $re = eval { qr/$t->{pattern}/i };
        return { state => 2, detail => 'invalid pattern', files => [] } unless $re && length $t->{pattern};
        my ($newest) = sort { (stat $b)[9] <=> (stat $a)[9] } @files;
        my @lines;
        if (open(my $fh, '<', $newest)) {
            seek($fh, -65536, 2) if -s $newest > 65536;
            @lines = <$fh>; close $fh;
        }
        my $n = $t->{tail_lines} || 50;
        @lines = @lines[-$n .. -1] if @lines > $n;
        my ($hit) = grep { $_ =~ $re } reverse @lines;
        if (defined $hit) { $hit =~ s/\s+$//; $hit = substr($hit, 0, 200); }
        push @per, { file => short_file($newest), state => (defined $hit ? 3 : 0),
                     detail => (defined $hit ? "found: $hit" : 'no error in the last ' . scalar(@lines) . ' lines') };
    }
    else {
        my $grace = 60 * ($t->{grace_min} // 0);
        my $warn  = 60 * ($t->{warn_min}  // 0);
        for my $f (@files) {
            my $d = load_json($f, undef);
            if (!defined $d) { push @per, { file => short_file($f), state => 2, detail => 'file is not valid JSON' }; next; }
            my $exp = parse_time(json_get($d, $t->{field}));
            if (!defined $exp) { push @per, { file => short_file($f), state => 2, detail => "field '$t->{field}' missing or not a time" }; next; }
            my $left = $exp - $now;
            my $bad  = ($left < -$grace) || ($warn && $left < $warn);
            my $txt  = $left >= 0 ? 'valid for ' . fmt_dur($left) : 'expired ' . fmt_dur(-$left) . ' ago';
            $txt .= $warn ? ' (alarm under ' . fmt_dur($warn) . ')' : ' (grace ' . fmt_dur($grace) . ')';
            push @per, { file => short_file($f), left => $left, exp => $exp, state => ($bad ? 1 : 0), detail => $txt };
        }
    }
    # Worst file decides. Ties: the one with the least time left.
    my ($w) = sort { $b->{state} <=> $a->{state} || ($a->{left} // 1e12) <=> ($b->{left} // 1e12) || ($b->{age} // 0) <=> ($a->{age} // 0) } @per;
    my $r = { state => $w->{state}, detail => (@per > 1 ? "$w->{file}: " : '') . $w->{detail}, files => \@per };
    $r->{left} = $w->{left} if defined $w->{left};
    $r->{age}  = $w->{age}  if defined $w->{age};
    return $r;
}

# --------------------------------------------------------------------------
# LoxBerry healthcheck
# --------------------------------------------------------------------------

# LoxBerry status: 3 error, 4 warning, 5 ok, 6 info, empty unknown.
# Loxone value:    2 error, 1 warning, 0 ok/info, 3 unknown.
sub health_code {
    my ($s) = @_;
    $s = '' unless defined $s;
    return 2 if $s eq '3';
    return 1 if $s eq '4';
    return 0 if $s eq '5' || $s eq '6';
    return 3;
}

our @HEALTH_TEXT = ('OK', 'WARNING', 'ERROR', 'UNKNOWN');

sub health_key {
    my ($sub) = @_;
    my $k = lc($sub // '');
    $k =~ s/^check_//;
    $k =~ s/^plugincheck_/plugin_/;
    $k =~ s/[^a-z0-9_]+/_/g;
    return $k;
}

# Runs LoxBerry's own healthcheck (the same one the System > Healthcheck page uses).
# Returns ($ok, $checks_arrayref, $error).
sub run_healthcheck {
    my ($timeout) = @_;
    $timeout ||= 240;
    my $hc = lbhome() . '/sbin/healthcheck.pl';
    return (0, [], "$hc not found") unless -f $hc;
    my $pid = open(my $fh, '-|');
    return (0, [], "fork failed: $!") unless defined $pid;
    if ($pid == 0) {
        open(STDERR, '>', '/dev/null');
        $ENV{SCRIPT_FILENAME} = undef;
        exec('/usr/bin/perl', $hc, 'action=check', 'output=json') or POSIX::_exit(1);
    }
    my $out = '';
    my $ok = eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm $timeout;
        local $/; $out = <$fh> // '';
        alarm 0;
        1;
    };
    if (!$ok) { kill 9, $pid; close $fh; return (0, [], "healthcheck.pl did not finish within $timeout s"); }
    close $fh;
    # Output is a JSON array; anything printed before it is ignored.
    $out =~ s/^[^\[]*//s;
    my $arr = eval { JSON->new->relaxed->decode($out) };
    return (0, [], 'healthcheck.pl returned no JSON') unless ref $arr eq 'ARRAY';
    my @checks;
    for my $r (@$arr) {
        next unless ref $r eq 'HASH' && $r->{sub};
        next if $r->{sub} eq 'plugincheck_watch2lox';   # our own summary - would echo itself
        my $res = $r->{result} // '';
        $res =~ s/<[^>]+>/ /g; $res =~ s/\s+/ /g; $res =~ s/^\s+|\s+$//g;
        push @checks, { key => health_key($r->{sub}), sub => $r->{sub}, title => $r->{title} // $r->{sub},
                        status => $r->{status} // '', code => health_code($r->{status}), result => $res };
    }
    return (1, \@checks, '');
}

sub read_file1 {
    my ($f) = @_;
    open(my $fh, '<', $f) or return undef;
    my $l = <$fh>; close $fh;
    chomp $l if defined $l;
    return $l;
}

sub df_pct {
    my ($path) = @_;
    my @l = `df -P "$path" 2>/dev/null`;
    return undef unless @l >= 2;
    return $l[-1] =~ /\s(\d+)%\s/ ? int($1) : undef;
}

# Raw system values, so Loxone can draw statistics without parsing texts.
sub metrics {
    my %m;
    my $t = read_file1('/sys/class/thermal/thermal_zone0/temp');
    $m{cpu_temp} = sprintf('%.0f', $t / 1000) if defined $t && $t =~ /^\d+$/;
    my $la = read_file1('/proc/loadavg');
    $m{load1} = sprintf('%.1f', $1) if defined $la && $la =~ /^([\d.]+)/;
    my %mi;
    if (open(my $fh, '<', '/proc/meminfo')) { while (<$fh>) { $mi{$1} = $2 if /^(\w+):\s+(\d+)/; } close $fh; }
    $m{mem_pct} = sprintf('%.0f', 100 * (1 - ($mi{MemAvailable} // 0) / $mi{MemTotal})) if $mi{MemTotal} && defined $mi{MemAvailable};
    my $r = df_pct('/');
    $m{rootfs_pct} = $r if defined $r;
    my $lg = df_pct(lbhome() . '/log/system_tmpfs');
    $m{logfs_pct} = $lg if defined $lg;
    my $up = read_file1('/proc/uptime');
    $m{uptime_h} = int($1 / 3600) if defined $up && $up =~ /^([\d.]+)/;
    return \%m;
}

our @METRICS = (
    [cpu_temp   => 'CPU temperature', 'degC'],
    [load1      => 'System load (1 min)', ''],
    [mem_pct    => 'RAM used', '%'],
    [rootfs_pct => 'Root filesystem used', '%'],
    [logfs_pct  => 'Log tmpfs used', '%'],
    [uptime_h   => 'Uptime', 'h'],
);

# --------------------------------------------------------------------------
# Network values for Loxone (computed from net.json + device settings)
# --------------------------------------------------------------------------

sub dev_cfg {
    my ($c, $mac) = @_;
    return $c->{devices}{$mac} || {};
}

# Returns arrayref of [key, value] for all network values (no change detection).
sub net_values {
    my ($c, $net) = @_;
    $net ||= load_json($NET_FILE, {});
    my @v;
    my $devs = $net->{devices} || {};
    my @on = grep { $devs->{$_}{online} } keys %$devs;
    my $unknown = grep { !dev_cfg($c, $_)->{known} } @on;
    my $new = grep { !dev_cfg($c, $_)->{known} } @{ $net->{new_last} || [] };
    push @v, ['net.online_count', scalar @on], ['net.unknown_count', $unknown];
    push @v, ['net.new_device', $new] if $c->{global}{net_alert_new};
    for my $mac (sort keys %{ $c->{devices} }) {
        my $d = $c->{devices}{$mac};
        next unless $d->{watch} && $d->{watch} ne 'off' && $d->{alias_id};
        my $on = $devs->{$mac} && $devs->{$mac}{online} ? 1 : 0;
        push @v, $d->{watch} eq 'offline' ? ["net.$d->{alias_id}.offline", $on ? 0 : 1] : ["net.$d->{alias_id}.online", $on];
    }
    return \@v;
}

# Sends network values that changed (all with $full). Returns the sent pairs.
sub net_udp {
    my ($c, $full) = @_;
    my $vals = net_values($c);
    my @udp;
    with_state(sub {
        my $sent = $_[0]{meta}{net_sent} ||= {};
        for my $p (@$vals) {
            # new_device is an event count per scan: always sent when > 0
            if ($p->[0] eq 'net.new_device' && $p->[1] > 0) { push @udp, $p; $sent->{ $p->[0] } = $p->[1]; next; }
            queue_changed(\@udp, $sent, $p->[0], $p->[1], $full, 0);
        }
    });
    udp_send($c, \@udp) if @udp;
    return \@udp;
}

1;
