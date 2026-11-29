#!/usr/bin/perl
# Watch2Lox - Web interface
# Pages: overview (default), tokens, tokenedit, health, net, devedit, settings, loxone, logs

use strict;
use warnings;
no warnings 'once';
use CGI;
use JSON;
use POSIX qw(strftime setsid);
use Encode qw(decode);
use LoxBerry::System;
use LoxBerry::Web;
use LoxBerry::Log;

require "$lbpbindir/Watch2Lox.pm";
require "$lbpbindir/Watch2LoxNet.pm";

my $plugin  = LoxBerry::System::plugindata();
my $version = $plugin->{PLUGINDB_VERSION} // '0.1.0';

my $log = LoxBerry::Log->new(
    name => 'webui', filename => "$lbplogdir/webui.log", append => 1, addtime => 1, stderr => 0,
);

my $q      = CGI->new;
my $page   = $q->param('page')   // 'overview';
my $action = $q->param('action') // '';
my $id     = $q->param('id')     // '';
my $c      = Watch2Lox::load_cfg();
my (@ok, @err);

sub H { return Watch2Lox::html(@_); }
sub P {
    my $v = $q->param($_[0]);
    return '' unless defined $v;
    $v = utf8::is_utf8($v) ? $v : decode('UTF-8', $v);
    $v =~ s/^\s+|\s+$//g;
    return $v;
}

# ------------------------------------------------------------------------------
# Download of the Virtual UDP Input template (before any HTML output)
# ------------------------------------------------------------------------------

if ($action eq 'download_viu') {
    my $pre  = $c->{global}{udp_prefix};
    my $port = $c->{global}{udp_port};
    my $st   = Watch2Lox::read_state();
    my $attrs = ' Signed="true" Analog="true" SourceValLow="0" DestValLow="0" SourceValHigh="100" DestValHigh="100" DefVal="0" MinVal="-2147483647" MaxVal="2147483647"';
    my $xml = qq{<?xml version="1.0" encoding="utf-8"?>\n};
    $xml .= qq{<VirtualInUdp Title="Watch2Lox" Comment="watch2lox - tokens, LoxBerry health, network" Address="" Port="$port">\n};
    for my $r (viu_rows($st)) {
        $xml .= qq{  <VirtualInUdpCmd Title="} . H($r->[1]) . qq{" Comment="} . H($r->[2]) . qq{" Address="" Check="$pre.$r->[0]=\\v"$attrs/>\n};
    }
    $xml .= "</VirtualInUdp>\n";
    binmode(STDOUT, ':encoding(UTF-8)');
    print "Content-Type: application/xml; charset=utf-8\n";
    print "Content-Disposition: attachment; filename=\"VIU_watch2lox.xml\"\n\n";
    print $xml;
    exit;
}

# ------------------------------------------------------------------------------
# Actions
# ------------------------------------------------------------------------------

if ($action eq 'detect_presets') {
    my @p = Watch2Lox::detect_presets($c);
    if (@p) {
        push @{ $c->{tokens} }, @p;
        Watch2Lox::save_cfg($c);
        push @ok, 'Added: ' . join(', ', map { $_->{name} } @p) . '.';
        LOGINF('Presets added: ' . join(', ', map { $_->{id} } @p));
        run_worker('--tokens');
    } else {
        push @err, 'No further known token source found among the installed plugins. Add other sources manually.';
    }
    $page = 'tokens';
}
elsif ($action eq 'save_token') {
    my $orig = P('orig_id');
    my $name = P('name');
    my $nid  = Watch2Lox::slug(P('tid') ne '' ? P('tid') : $name);
    my $type = P('type');
    if ($name eq '' || $nid eq '')                                  { push @err, 'Name is required.'; }
    elsif (!grep { $_ eq $type } keys %{ { @Watch2Lox::TOKEN_TYPES } }) { push @err, 'Unknown check type.'; }
    elsif (P('path') eq '')                                         { push @err, 'File / path is required.'; }
    elsif ($nid ne $orig && Watch2Lox::find_token($c, $nid))        { push @err, "ID '$nid' already exists."; }
    elsif ($type eq 'log_pattern' && !eval { qr/@{[ P('pattern') ]}/ }) { push @err, 'The search pattern is not a valid regular expression.'; }
    else {
        my $t = $orig ne '' ? Watch2Lox::find_token($c, $orig) : undef;
        unless ($t) { $t = {}; push @{ $c->{tokens} }, $t; }
        %$t = (%$t, id => $nid, name => $name, type => $type, path => P('path'), field => P('field') || 'expires_at',
               grace_min => int(P('grace_min') || 0), warn_min => int(P('warn_min') || 0), max_age_min => int(P('max_age_min') || 120),
               pattern => P('pattern'), tail_lines => int(P('tail_lines') || 50), enabled => P('enabled') eq '0' ? 0 : 1);
        $t->{plugin} //= '';
        Watch2Lox::save_cfg($c);
        my $r = Watch2Lox::check_token($t);
        push @ok, "'$name' saved. Check now: $Watch2Lox::STATE_TEXT[$r->{state}] - $r->{detail}";
        LOGINF("Token source '$nid' saved");
        run_worker('--tokens');
        $page = 'tokens';
    }
    $page = 'tokenedit' if @err;
}
elsif ($action eq 'delete_token') {
    my $t = Watch2Lox::find_token($c, $id);
    if ($t) {
        $c->{tokens} = [ grep { $_->{id} ne $id } @{ $c->{tokens} } ];
        Watch2Lox::save_cfg($c);
        push @ok, "'$t->{name}' removed.";
        run_worker('--tokens');
    }
    $page = 'tokens';
}
elsif ($action eq 'check_tokens') {
    run_worker('--tokens');
    push @ok, 'All token sources checked.';
    $page = 'tokens';
}
elsif ($action eq 'run_health') {
    run_worker('--health');
    my $h = Watch2Lox::read_state()->{health};
    if ($h->{error}) { push @err, "Healthcheck failed: $h->{error}"; }
    else             { push @ok, 'LoxBerry healthcheck done: ' . ($h->{errors} // 0) . ' error(s), ' . ($h->{warnings} // 0) . ' warning(s).'; }
    $page = 'health';
}
elsif ($action eq 'scan_net' || $action eq 'scan_quick') {
    if (Watch2LoxNet::scan_running()) { push @err, 'A scan is already running.'; }
    else {
        start_detached("$lbpbindir/netscan.pl", $action eq 'scan_quick' ? '--quick' : ());
        sleep 1;
        push @ok, 'Network scan started - the page refreshes until it is finished (usually 20-60 s).';
    }
    $page = 'net';
}
elsif ($action eq 'save_device') {
    my $mac = Watch2LoxNet::norm_mac(P('mac'));
    if (!$mac) { push @err, 'Invalid MAC address.'; }
    else {
        my $alias = P('alias');
        my $aid   = Watch2Lox::slug(P('alias_id') ne '' ? P('alias_id') : $alias);
        my $watch = P('watch') || 'off';
        my ($dup) = grep { $_ ne $mac && ($c->{devices}{$_}{alias_id} // '') eq $aid } keys %{ $c->{devices} };
        if ($watch ne 'off' && $aid eq '') { push @err, 'A name (Loxone ID) is required to send this device to Loxone.'; }
        elsif ($aid ne '' && $dup)         { push @err, "Loxone ID '$aid' is already used by $dup."; }
        else {
            $c->{devices}{$mac} = { alias => $alias, alias_id => $aid, note => P('note'), known => (P('known') eq '1' ? 1 : 0), watch => $watch };
            delete $c->{devices}{$mac} if $alias eq '' && P('note') eq '' && !$c->{devices}{$mac}{known} && $watch eq 'off';
            Watch2Lox::save_cfg($c);
            Watch2Lox::net_udp($c, 0);
            push @ok, "Device $mac saved.";
            $page = 'net';
        }
    }
    $page = 'devedit' if @err;
}
elsif ($action eq 'known_all') {
    my $net = Watch2Lox::load_json($Watch2Lox::NET_FILE, {});
    my $n = 0;
    for my $mac (keys %{ $net->{devices} || {} }) {
        next unless $net->{devices}{$mac}{online};
        next if $c->{devices}{$mac}{known};
        $c->{devices}{$mac} ||= { watch => 'off' };
        $c->{devices}{$mac}{known} = 1;
        $n++;
    }
    Watch2Lox::save_cfg($c);
    Watch2Lox::net_udp($c, 0);
    push @ok, "$n device(s) marked as known. From now on only devices that appear later count as unknown / new.";
    $page = 'net';
}
elsif ($action eq 'oui_update') {
    my ($ok, $r) = Watch2LoxNet::oui_update();
    if ($ok) { push @ok, "Vendor registry updated from IEEE: $r manufacturers. Applied at the next scan."; LOGOK("OUI registry updated ($r)"); }
    else     { push @err, "Vendor registry update failed: $r (the bundled registry stays in use)."; }
    $page = 'settings';
}
elsif ($action eq 'save_settings') {
    my $g = $c->{global};
    $g->{ms_no}               = int(P('ms_no') || 1);
    $g->{udp_port}            = int(P('udp_port') || 7089);
    my $pre = P('udp_prefix'); $pre =~ s/[^A-Za-z0-9_]//g; $g->{udp_prefix} = $pre || 'watch2lox';
    $g->{resend_hours}        = int(P('resend_hours') || 0);
    $g->{lox_mode}            = P('lox_mode') eq 'detail' ? 'detail' : 'summary';
    $g->{notify_tokens}       = P('notify_tokens') eq '0' ? 0 : 1;
    $g->{notify_health}       = P('notify_health') eq '1' ? 1 : 0;
    $g->{token_interval_min}  = int(P('token_interval_min') || 5);
    $g->{health_enable}       = P('health_enable') eq '0' ? 0 : 1;
    $g->{health_interval_min} = int(P('health_interval_min') || 15);
    $g->{health_metrics}      = P('health_metrics') eq '0' ? 0 : 1;
    $g->{net_enable}          = P('net_enable') eq '0' ? 0 : 1;
    $g->{net_interval_min}    = int(P('net_interval_min') || 15);
    $g->{net_deep}            = P('net_deep') eq '0' ? 0 : 1;
    $g->{net_miss_scans}      = int(P('net_miss_scans') || 2);
    $g->{net_prune_days}      = int(P('net_prune_days') || 90);
    $g->{net_alert_new}       = P('net_alert_new') eq '0' ? 0 : 1;
    my $cidr = P('net_cidr');
    if ($cidr ne '' && $cidr !~ /^\d+\.\d+\.\d+\.\d+\/(2[2-9]|30)$/) { push @err, 'Subnet must look like 192.168.0.0/24 (prefix /22 to /30) or stay empty.'; }
    else { $g->{net_cidr} = $cidr; }
    Watch2Lox::save_cfg($c);
    push @ok, 'Settings saved.' unless @err;
    $page = 'settings';
}
elsif ($action eq 'udp_test') {
    my $n = Watch2Lox::udp_send($c, [['test', time() % 1000]]);
    my $ip = Watch2Lox::ms_ip($c) // 'none';
    if ($n) { push @ok, "Test datagram '$c->{global}{udp_prefix}.test=...' sent to $ip:$c->{global}{udp_port}. Check the Loxone UDP monitor."; }
    else    { push @err, "UDP send failed (Miniserver: $ip)."; }
    $page = 'loxone';
}
elsif ($action eq 'resend_all') {
    run_worker('--force');
    push @ok, 'All values resent to the Miniserver (the network scan runs in the background).';
    $page = 'loxone';
}

$c = Watch2Lox::load_cfg();
my $st = Watch2Lox::read_state();

# ------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------

my $scanning = Watch2LoxNet::scan_running();
LoxBerry::Web::lbheader("Watch2Lox V$version", '', 'help.html');
binmode(STDOUT, ':encoding(UTF-8)');
print css();
print qq{<meta http-equiv="refresh" content="5;url=index.cgi?page=net">} if $scanning && $page eq 'net';
my %tabs = (overview => 'Overview', tokens => 'Tokens', health => 'LoxBerry health', net => 'Network devices', settings => 'Settings', loxone => 'Loxone', logs => 'Logs');
print '<div class="w2l-nav">';
for my $t (qw(overview tokens health net settings loxone logs)) {
    my $cls = ($page eq $t || ($t eq 'tokens' && $page eq 'tokenedit') || ($t eq 'net' && $page eq 'devedit')) ? ' class="active"' : '';
    print qq{<a href="index.cgi?page=$t"$cls>$tabs{$t}</a>};
}
print '</div>';
print qq{<div class="w2l-msg ok">} . H($_) . '</div>' for @ok;
print qq{<div class="w2l-msg err">} . H($_) . '</div>' for @err;

if    ($page eq 'tokens')    { page_tokens(); }
elsif ($page eq 'tokenedit') { page_tokenedit(); }
elsif ($page eq 'health')    { page_health(); }
elsif ($page eq 'net')       { page_net(); }
elsif ($page eq 'devedit')   { page_devedit(); }
elsif ($page eq 'settings')  { page_settings(); }
elsif ($page eq 'loxone')    { page_loxone(); }
elsif ($page eq 'logs')      { page_logs(); }
else                         { page_overview(); }

print qq{<p class="w2l-foot">watch2lox $version</p>};
binmode(STDOUT, ':raw');
LoxBerry::Web::lbfooter();
exit;

# ------------------------------------------------------------------------------

sub run_worker { system('/usr/bin/perl', "$lbpbindir/worker.pl", '--wait', @_); }

sub start_detached {
    my (@cmd) = @_;
    my $pid = fork();
    return unless defined $pid;
    if ($pid == 0) {
        setsid();
        open(STDIN, '<', '/dev/null'); open(STDOUT, '>', '/dev/null'); open(STDERR, '>', '/dev/null');
        exec('/usr/bin/perl', @cmd) or POSIX::_exit(1);
    }
}

sub form_start { return qq{<form method="post" action="index.cgi" data-ajax="false" style="display:inline">}; }

sub btn {
    my ($act, $label, $extra, $confirm) = @_;
    my $hid = '';
    for my $k (sort keys %{ $extra || {} }) { $hid .= qq{<input type="hidden" name="$k" value="} . H($extra->{$k}) . '">'; }
    my $onc = $confirm ? q{ onclick="return confirm('} . H($confirm) . q{');"} : '';
    return form_start() . qq{<input type="hidden" name="action" value="$act">$hid<button type="submit" class="w2l-btn" data-role="none"$onc>$label</button></form>};
}

sub sel {
    my ($name, $cur, @opts) = @_;
    my $h = qq{<select name="$name" data-role="none">};
    while (@opts) {
        my ($v, $l) = splice(@opts, 0, 2);
        my $s = (defined $cur && "$cur" eq "$v") ? ' selected' : '';
        $h .= qq{<option value="} . H($v) . qq{"$s>} . H($l) . '</option>';
    }
    return $h . '</select>';
}

sub badge {
    my ($code, $text) = @_;
    my $cls = (qw(green amber red grey))[$code] // 'grey';
    return qq{<span class="b $cls">} . H($text) . '</span>';
}

sub tok_badge {
    my ($s) = @_;
    return badge(3, 'not checked') unless $s;
    my $code = $s->{state} == 0 ? 0 : $s->{state} == 2 ? 3 : 2;
    return badge($code, $Watch2Lox::STATE_TEXT[ $s->{state} ]);
}

sub net_data { return Watch2Lox::load_json($Watch2Lox::NET_FILE, {}); }

sub page_overview {
    my $h = $st->{health} || {};
    my @tok = @{ $c->{tokens} };
    my $bad = grep { ($st->{tokens}{ $_->{id} }{state} // 0) } @tok;
    my $net = net_data();
    my $devs = $net->{devices} || {};
    my @on = grep { $devs->{$_}{online} } keys %$devs;
    my $unk = grep { !Watch2Lox::dev_cfg($c, $_)->{known} } @on;
    my $hb = Watch2Lox::read_file1("$lbplogdir/worker.heartbeat") // 0;

    print '<div class="w2l-cards">';
    print '<div class="w2l-card"><h3>Tokens</h3><p class="big">' . ($bad ? badge(2, "$bad not renewed") : @tok ? badge(0, 'all OK') : badge(3, 'none configured')) . '</p><p>'
        . scalar(@tok) . ' source(s), last check ' . Watch2Lox::fmt_time($st->{meta}{last_tokens}) . '</p><a href="index.cgi?page=tokens">Details</a></div>';
    my $hs = !$c->{global}{health_enable} ? badge(3, 'disabled') : $h->{error} ? badge(2, 'check failed') : !$h->{ran} ? badge(3, 'not run yet')
           : $h->{errors} ? badge(2, "$h->{errors} error(s)") : $h->{warnings} ? badge(1, "$h->{warnings} warning(s)") : badge(0, 'all OK');
    my $m = $h->{metrics} || {};
    print '<div class="w2l-card"><h3>LoxBerry health</h3><p class="big">' . $hs . '</p><p>'
        . (defined $m->{cpu_temp} ? "CPU $m->{cpu_temp} &deg;C &middot; " : '') . (defined $m->{load1} ? "load $m->{load1} &middot; " : '')
        . (defined $m->{rootfs_pct} ? "disk $m->{rootfs_pct} %" : '') . '<br>last run ' . Watch2Lox::fmt_time($h->{ran}) . '</p><a href="index.cgi?page=health">Details</a></div>';
    my $ns = !$c->{global}{net_enable} ? badge(3, 'disabled') : !$net->{last_scan} ? badge(3, 'not scanned yet') : $unk ? badge(1, "$unk unknown") : badge(0, 'all known');
    print '<div class="w2l-card"><h3>Network</h3><p class="big">' . $ns . '</p><p>' . scalar(@on) . ' online / ' . scalar(keys %$devs) . ' seen' . ($net->{cidr} ? " in $net->{cidr}" : '')
        . '<br>last scan ' . Watch2Lox::fmt_time($net->{last_scan}) . '</p><a href="index.cgi?page=net">Details</a></div>';
    print '</div>';
    print '<p class="w2l-hint">Worker heartbeat: ' . Watch2Lox::fmt_time($hb) . (time() - $hb > 300 ? ' <span class="b red">cron does not run</span>' : '') . '. All values go to the Miniserver by UDP ('
        . H(Watch2Lox::ms_ip($c) // 'no Miniserver') . ':' . H($c->{global}{udp_port}) . ') only when they change. The plugin also reports its own state in LoxBerry System &rarr; Healthcheck.</p>';
}

# --- tokens ---------------------------------------------------------------------

sub page_tokens {
    print '<div class="w2l-bar">' . btn('check_tokens', 'Check all now') . btn('detect_presets', 'Detect token sources of installed plugins')
        . qq{<a class="w2l-btn" href="index.cgi?page=tokenedit" data-ajax="false">+ Add source manually</a></div>};
    unless (@{ $c->{tokens} }) {
        print '<p>No token sources yet. <b>Detect token sources</b> adds the known ones (Rituals2Lox, BMW CarData, INSTAR Cloud). Anything else can be added manually: a JSON file with an expiry time, a file that must be rewritten regularly, or an error text in a log.</p>';
        return;
    }
    my %ty = @Watch2Lox::TOKEN_TYPES;
    print '<table class="w2l-tab"><tr><th>Source</th><th>Status</th><th>Detail</th><th>Check</th><th>Loxone</th><th></th></tr>';
    for my $t (@{ $c->{tokens} }) {
        my $s = $st->{tokens}{ $t->{id} };
        my $status = $t->{enabled} ? tok_badge($s) : badge(3, 'disabled');
        $status .= '<br><small>since ' . Watch2Lox::fmt_time($s->{since}) . '</small>' if $s && $s->{state};
        my $det = $s ? H($s->{detail}) : '';
        if ($s && @{ $s->{files} || [] } > 1) {
            $det .= '<br><small>' . join('<br>', map { H("$_->{file}: $_->{detail}") } @{ $s->{files} }) . '</small>';
        }
        my $how = H($ty{ $t->{type} } // $t->{type}) . '<br><small><code>' . H($t->{path}) . '</code>'
            . ($t->{type} eq 'json_expiry' ? ' &rarr; <code>' . H($t->{field}) . '</code>' : '') . '</small>';
        print '<tr><td><b>' . H($t->{name}) . '</b><br><small>' . H($t->{id}) . ($t->{plugin} ? ' &middot; ' . H($t->{plugin}) : '') . "</small></td><td>$status</td><td>$det</td><td>$how</td>";
        print '<td>' . (($c->{global}{lox_mode} // '') eq 'detail' ? '<code>' . H("$c->{global}{udp_prefix}.token.$t->{id}.state") . '</code>' : '<small>in <code>token.problem_count</code></small>') . '</td><td class="act">'
            . qq{<a class="w2l-btn" href="index.cgi?page=tokenedit&amp;id=} . H($t->{id}) . '" data-ajax="false">Edit</a>'
            . btn('delete_token', 'Delete', { id => $t->{id} }, "Remove $t->{name}?") . '</td></tr>';
    }
    print '</table>';
    print '<p class="w2l-hint">0 = OK, 1 = token not renewed (expired beyond the grace time, or file not rewritten in time), 2 = source missing / unreadable, 3 = error text in log. '
        . "Checked every $c->{global}{token_interval_min} min. Token values themselves are never shown or sent.</p>";
    my @other = grep { my $f = $_; !grep { $_->{plugin} eq $f } @{ $c->{tokens} } } qw(hue2lox MiRobot2Lox-NG natede2lox);
    my $inst = Watch2Lox::plugin_folders();
    my @here = grep { $inst->{$_} } @other;
    print '<p class="w2l-hint">Not preset: ' . H(join(', ', @here)) . ' - their keys (Hue application key, miIO device tokens) do not expire, so there is nothing to renew. If a plugin stores a cloud session with an expiry, add it with "Add source manually".</p>' if @here;
}

sub page_tokenedit {
    my $t = $id ne '' ? Watch2Lox::find_token($c, $id) : undef;
    my $v = $t || { type => 'json_expiry', field => 'expires_at', grace_min => 10, warn_min => 0, max_age_min => 120, tail_lines => 50, enabled => 1 };
    if (@err) { $v = { map { $_ => P($_) } qw(name path field grace_min warn_min max_age_min pattern tail_lines type enabled) }; $v->{id} = P('tid'); }
    print '<h2>' . ($t ? 'Edit ' . H($t->{name}) : 'New token source') . '</h2>';
    print form_start() . '<input type="hidden" name="action" value="save_token"><input type="hidden" name="orig_id" value="' . H($t ? $t->{id} : '') . '">';
    print '<table class="w2l-form">';
    print '<tr><td>Name</td><td><input name="name" size="40" value="' . H($v->{name}) . '" data-role="none"></td><td></td></tr>';
    print '<tr><td>ID (Loxone)</td><td><input name="tid" size="20" value="' . H($v->{id}) . '" data-role="none"></td><td>a-z and 0-9, empty = from name</td></tr>';
    print '<tr><td>Active</td><td>' . sel('enabled', $v->{enabled}, 1 => 'yes', 0 => 'no') . '</td><td></td></tr>';
    print '<tr><td>Check type</td><td>' . sel('type', $v->{type}, @Watch2Lox::TOKEN_TYPES) . '</td><td></td></tr>';
    print '<tr><td>File</td><td><input name="path" size="60" value="' . H($v->{path}) . '" data-role="none"></td><td>relative to /opt/loxberry or absolute; wildcards allowed (<code>data/plugins/x/accounts/*/tokens.json</code>) - the worst file counts</td></tr>';
    print '<tr><td colspan="3"><b>Expiry time in a JSON file</b></td></tr>';
    print '<tr><td>JSON field</td><td><input name="field" size="30" value="' . H($v->{field}) . '" data-role="none"></td><td>dotted path, e.g. <code>expires_at</code> or <code>auth.token.exp</code>; epoch seconds, epoch ms or ISO 8601</td></tr>';
    print '<tr><td>Grace</td><td><input name="grace_min" size="6" value="' . H($v->{grace_min}) . '" data-role="none"> min</td><td>alarm when the token has been expired for longer than this (time for the plugin\'s own renewal)</td></tr>';
    print '<tr><td>Early alarm</td><td><input name="warn_min" size="6" value="' . H($v->{warn_min}) . '" data-role="none"> min</td><td>0 = off; otherwise alarm already when less than this is left (for long-lived refresh tokens)</td></tr>';
    print '<tr><td colspan="3"><b>File must be rewritten regularly</b></td></tr>';
    print '<tr><td>Max. age</td><td><input name="max_age_min" size="6" value="' . H($v->{max_age_min}) . '" data-role="none"> min</td><td>alarm when the file was not rewritten for longer</td></tr>';
    print '<tr><td colspan="3"><b>Error text in a log file</b></td></tr>';
    print '<tr><td>Pattern</td><td><input name="pattern" size="50" value="' . H($v->{pattern}) . '" data-role="none"></td><td>regular expression, case-insensitive</td></tr>';
    print '<tr><td>Last lines</td><td><input name="tail_lines" size="6" value="' . H($v->{tail_lines}) . '" data-role="none"></td><td>only these last lines of the newest matching file are searched, so the alarm clears once the plugin logs successful runs again</td></tr>';
    print '</table><button type="submit" class="w2l-btn" data-role="none">Save</button> <a class="w2l-btn" href="index.cgi?page=tokens" data-ajax="false">Cancel</a></form>';
}

# --- health ----------------------------------------------------------------------

sub page_health {
    my $h = $st->{health} || {};
    print '<div class="w2l-bar">' . btn('run_health', 'Run healthcheck now') . '</div>';
    unless ($c->{global}{health_enable}) { print '<p>The LoxBerry healthcheck is disabled in Settings.</p>'; return; }
    print '<p class="w2l-hint">Source: LoxBerry\'s own <code>sbin/healthcheck.pl</code> (the same checks as System &rarr; Healthcheck, including other plugins\' checks), run every '
        . H($c->{global}{health_interval_min}) . ' min. Last run ' . Watch2Lox::fmt_time($h->{ran}) . '.</p>';
    print '<div class="w2l-msg err">' . H($h->{error}) . '</div>' if $h->{error};
    my $pre = H($c->{global}{udp_prefix});
    if (@{ $h->{checks} || [] }) {
        print '<table class="w2l-tab"><tr><th>Check</th><th>Status</th><th>Result</th><th>Loxone</th></tr>';
        for my $k (@{ $h->{checks} }) {
            print '<tr><td>' . H($k->{title}) . '</td><td>' . badge($k->{code}, $Watch2Lox::HEALTH_TEXT[ $k->{code} ] . ($k->{status} eq '6' ? ' (info)' : '')) . '</td><td><small>' . H($k->{result}) . '</small></td><td>'
                . (($c->{global}{lox_mode} // '') eq 'detail' ? "<code>$pre.health." . H($k->{key}) . '</code>' : "<small>in <code>$pre.health.worst</code></small>") . '</td></tr>';
        }
        print '</table>';
    }
    my $m = $h->{metrics} || {};
    if (%$m) {
        print '<h3>System values</h3><table class="w2l-tab"><tr><th>Value</th><th></th><th>Loxone</th></tr>';
        for my $x (@Watch2Lox::METRICS) {
            next unless defined $m->{ $x->[0] };
            print '<tr><td>' . H($x->[1]) . '</td><td>' . H($m->{ $x->[0] }) . ' ' . ($x->[2] eq 'degC' ? '&deg;C' : H($x->[2])) . "</td><td><code>$pre.health.$x->[0]</code></td></tr>";
        }
        print '</table>';
    }
}

# --- network ---------------------------------------------------------------------

sub page_net {
    my $net = net_data();
    my $devs = $net->{devices} || {};
    my $show = $q->param('show') // 'online';
    my $status = '';
    if ($scanning) {
        my $s = Watch2Lox::read_file1($Watch2Lox::NET_STATUS) // '';
        my (undef, $txt) = split /\t/, $s, 2;
        $status = '<div class="w2l-msg ok">Scan running: ' . H($txt // '...') . '</div>';
    }
    print $status;
    print '<div class="w2l-bar">' . btn('scan_net', 'Scan now (full)') . btn('scan_quick', 'Quick presence scan')
        . btn('known_all', 'Mark all online devices as known', {}, 'Mark every device that is online now as known?') . ' &nbsp; Show: ';
    for my $f (['online', 'online'], ['unknown', 'unknown only'], ['all', 'all incl. offline']) {
        print qq{<a class="w2l-btn} . ($show eq $f->[0] ? ' on' : '') . qq{" href="index.cgi?page=net&amp;show=$f->[0]" data-ajax="false">$f->[1]</a>};
    }
    print '</div>';
    unless (%$devs) { print '<p>No scan yet. Click <b>Scan now</b>.</p>' unless $scanning; return; }
    my @list = sort { Watch2LoxNet::ip_num($devs->{$a}{ip}) <=> Watch2LoxNet::ip_num($devs->{$b}{ip}) } keys %$devs;
    @list = grep { $devs->{$_}{online} } @list if $show eq 'online';
    @list = grep { $devs->{$_}{online} && !Watch2Lox::dev_cfg($c, $_)->{known} } @list if $show eq 'unknown';
    my %new = map { $_ => 1 } @{ $net->{new_last} || [] };
    my %cnt;
    $cnt{ $devs->{$_}{category} // 'unknown' }++ for grep { $devs->{$_}{online} } keys %$devs;
    print '<p class="w2l-hint">' . join(' &middot; ', map { H($Watch2LoxNet::CAT_TEXT{$_} // $_) . ": $cnt{$_}" } sort { $cnt{$b} <=> $cnt{$a} } keys %cnt) . '</p>';
    print '<table class="w2l-tab"><tr><th></th><th>Name</th><th>What it is</th><th>Manufacturer (MAC)</th><th>IP</th><th>MAC</th><th>Seen</th><th>Details</th><th></th></tr>';
    for my $mac (@list) {
        my $d  = $devs->{$mac};
        my $dc = Watch2Lox::dev_cfg($c, $mac);
        my $dot = $d->{online} ? '<span class="dot on" title="online"></span>' : '<span class="dot off" title="offline"></span>';
        my $name = $dc->{alias} ? '<b>' . H($dc->{alias}) . '</b>' . ($d->{name} && $d->{name} ne $dc->{alias} ? '<br><small>' . H($d->{name}) . '</small>' : '') : H($d->{name} || '-');
        $name .= ' ' . badge(1, 'new') if $new{$mac} && !$dc->{known};
        $name .= ' ' . badge(3, 'unknown') if !$dc->{known} && !$new{$mac};
        $name .= '<br><small>' . H($dc->{note}) . '</small>' if $dc->{note};
        my $what = '<span class="cat">' . H($Watch2LoxNet::CAT_TEXT{ $d->{category} // 'unknown' } // '') . '</span><br>' . H($d->{desc} // '') . ($d->{model} ? '<br><small>' . H($d->{model}) . '</small>' : '');
        my $mc = H($mac) . ($d->{random_mac} ? '<br>' . badge(3, 'private MAC') : '');
        my @det;
        push @det, 'DNS ' . H($d->{dns}) if $d->{dns};
        push @det, 'mDNS ' . H($d->{mdns_host}) if $d->{mdns_host} && ($d->{dns} // '') ne $d->{mdns_host};
        push @det, 'NetBIOS ' . H($d->{nbname}) if $d->{nbname};
        push @det, 'services ' . H(join(' ', map { s/^_|\._(tcp|udp)$//gr } @{ $d->{services} || [] })) if @{ $d->{services} || [] };
        push @det, 'UPnP ' . H(join(' / ', grep { $_ } $d->{ssdp_mfr}, $d->{ssdp_model})) if $d->{ssdp_mfr} || $d->{ssdp_model};
        push @det, 'web &quot;' . H($d->{http_title}) . '&quot;' if $d->{http_title};
        push @det, 'ports ' . H(join(',', @{ $d->{ports} || [] })) if @{ $d->{ports} || [] };
        push @det, 'used by ' . H(join(', ', @{ $d->{plugins} || [] })) if @{ $d->{plugins} || [] };
        push @det, 'Loxone ' . H($dc->{watch}) . ': <code>' . H("net.$dc->{alias_id}") . '</code>' if ($dc->{watch} // 'off') ne 'off';
        my $seen = ($d->{online} ? 'since ' . Watch2Lox::fmt_time($d->{first_seen}) : 'last ' . Watch2Lox::fmt_time($d->{last_seen}));
        print "<tr><td>$dot</td><td>$name</td><td>$what</td><td>" . H($d->{vendor} || ($d->{random_mac} ? '(randomised)' : '?')) . '</td><td><a href="http://' . H($d->{ip}) . '" target="_blank">' . H($d->{ip}) . "</a></td><td><small>$mc</small></td>"
            . "<td><small>$seen</small></td><td><small>" . join('<br>', @det) . '</small></td>'
            . qq{<td class="act"><a class="w2l-btn" href="index.cgi?page=devedit&amp;mac=} . H($mac) . '" data-ajax="false">Edit</a></td></tr>';
    }
    print '</table>';
    print '<p class="w2l-hint">Subnet ' . H($net->{cidr} // '?') . ' via ' . H($net->{iface}{if} // '?') . ', last scan ' . Watch2Lox::fmt_time($net->{last_scan}) . " ($net->{duration} s), full identification "
        . Watch2Lox::fmt_time($net->{last_deep}) . '. LoxBerry sees all devices of the subnet (WiFi and cable alike) - whether a device is on WiFi is only known to the router / access point. '
        . 'A device counts as offline after ' . H($c->{global}{net_miss_scans}) . ' missed scans. "Private MAC" = randomised WiFi address of a phone / tablet / notebook: the manufacturer cannot be read from it, give the device a name.</p>';
}

sub page_devedit {
    my $mac = Watch2LoxNet::norm_mac(scalar $q->param('mac'));
    my $d   = net_data()->{devices}{$mac} || { mac => $mac };
    my $dc  = Watch2Lox::dev_cfg($c, $mac);
    $dc = { map { $_ => P($_) } qw(alias alias_id note known watch) } if @err;
    print '<h2>Device ' . H($mac) . '</h2>';
    print '<p>' . H(join(' / ', grep { $_ } $d->{name}, $d->{desc}, $d->{vendor}, $d->{ip})) . '</p>';
    print form_start() . '<input type="hidden" name="action" value="save_device"><input type="hidden" name="mac" value="' . H($mac) . '">';
    print '<table class="w2l-form">';
    print '<tr><td>Name</td><td><input name="alias" size="40" value="' . H($dc->{alias}) . '" data-role="none"></td><td>your own name, e.g. "Jan iPhone"</td></tr>';
    print '<tr><td>Loxone ID</td><td><input name="alias_id" size="20" value="' . H($dc->{alias_id}) . '" data-role="none"></td><td>a-z, 0-9; empty = from name</td></tr>';
    print '<tr><td>Note</td><td><input name="note" size="60" value="' . H($dc->{note}) . '" data-role="none"></td><td></td></tr>';
    print '<tr><td>Known device</td><td>' . sel('known', $dc->{known} ? 1 : 0, 1 => 'yes - mine', 0 => 'no - unknown') . '</td><td>unknown devices are counted in <code>net.unknown_count</code></td></tr>';
    print '<tr><td>Send to Loxone</td><td>' . sel('watch', $dc->{watch} || 'off', off => 'no', presence => 'presence: .online = 1 while in the network', offline => 'alarm: .offline = 1 when it disappears')
        . '</td><td>presence suits phones, the alarm suits fixed devices (Hue Bridge, cameras, Growatt ...)</td></tr>';
    print '</table><button type="submit" class="w2l-btn" data-role="none">Save</button> <a class="w2l-btn" href="index.cgi?page=net" data-ajax="false">Cancel</a></form>';
}

# --- settings --------------------------------------------------------------------

sub page_settings {
    my $g  = $c->{global};
    my %ms = LoxBerry::System::get_miniservers();
    my @msopts = map { ($_ => ($ms{$_}{Name} // "Miniserver $_") . ' (' . ($ms{$_}{IPAddress} // '?') . ')') } sort { $a <=> $b } keys %ms;
    @msopts = (1 => 'Miniserver 1') unless @msopts;
    my $if = Watch2LoxNet::iface_info();
    my $auto = Watch2LoxNet::scan_cidr({ global => { net_cidr => '' } }, $if);
    my $oi = Watch2LoxNet::oui_info();
    print qq{<form method="post" action="index.cgi" data-ajax="false"><input type="hidden" name="action" value="save_settings">};
    print '<h2>Loxone</h2><table class="w2l-form">';
    print '<tr><td>Miniserver</td><td>' . sel('ms_no', $g->{ms_no}, @msopts) . '</td><td></td></tr>';
    print '<tr><td>UDP port</td><td><input name="udp_port" value="' . H($g->{udp_port}) . '" data-role="none" size="6"></td><td>port of the Virtual UDP Input (instar2lox uses 7088 - keep them separate)</td></tr>';
    print '<tr><td>UDP prefix</td><td><input name="udp_prefix" value="' . H($g->{udp_prefix}) . '" data-role="none"></td><td></td></tr>';
    print '<tr><td>Values to Loxone</td><td>' . sel('lox_mode', $g->{lox_mode}, summary => 'summary - one input for tokens, one for health', detail => 'detail - every token, every check, system values')
        . '</td><td>summary: <code>token.problem_count</code> and <code>health.worst</code> only; the network values are not affected</td></tr>';
    print '<tr><td>Resend all values</td><td>' . sel('resend_hours', $g->{resend_hours}, 0 => 'never (changes only)', 1 => 'every hour', 6 => 'every 6 hours', 24 => 'once a day') . '</td><td>refreshes Loxone after a Miniserver restart</td></tr></table>';
    print '<h2>Notifications</h2><table class="w2l-form">';
    print '<tr><td>Token problem</td><td>' . sel('notify_tokens', $g->{notify_tokens}, 1 => 'notify', 0 => 'do not notify') . '</td><td>LoxBerry notification when a token is not renewed and when it is OK again</td></tr>';
    print '<tr><td>Healthcheck error</td><td>' . sel('notify_health', $g->{notify_health}, 0 => 'do not notify', 1 => 'notify') . '</td><td>when a check turns to ERROR and when it clears</td></tr></table>';
    print '<p class="w2l-hint">Notifications appear under the bell icon in LoxBerry. Mail delivery: LoxBerry &rarr; Mail Server &rarr; send notifications by mail; MQTT Gateway publishes them too.</p>';
    print '<h2>Tokens</h2><table class="w2l-form">';
    print '<tr><td>Check interval</td><td>' . sel('token_interval_min', $g->{token_interval_min}, map { ($_ => "$_ min") } 1, 2, 5, 10, 15, 30) . '</td><td>reads local files only - no API calls</td></tr></table>';
    print '<h2>LoxBerry health</h2><table class="w2l-form">';
    print '<tr><td>Healthcheck</td><td>' . sel('health_enable', $g->{health_enable}, 1 => 'enabled', 0 => 'disabled') . '</td><td>runs sbin/healthcheck.pl</td></tr>';
    print '<tr><td>Interval</td><td>' . sel('health_interval_min', $g->{health_interval_min}, map { ($_ => "$_ min") } 5, 10, 15, 30, 60, 180) . '</td><td>a run takes 5-60 s on a Raspberry Pi</td></tr>';
    print '<tr><td>System values</td><td>' . sel('health_metrics', $g->{health_metrics}, 1 => 'send', 0 => 'do not send') . '</td><td>CPU temperature, load, RAM, disk, log tmpfs, uptime as numbers (detail mode only)</td></tr></table>';
    print '<h2>Network</h2><table class="w2l-form">';
    print '<tr><td>Inventory</td><td>' . sel('net_enable', $g->{net_enable}, 1 => 'enabled', 0 => 'disabled') . '</td><td></td></tr>';
    print '<tr><td>Scan interval</td><td>' . sel('net_interval_min', $g->{net_interval_min}, map { ($_ => "$_ min") } 2, 5, 10, 15, 30, 60) . '</td><td>for phone presence use 2-5 min</td></tr>';
    print '<tr><td>Identification</td><td>' . sel('net_deep', $g->{net_deep}, 1 => 'full (mDNS, UPnP, NetBIOS, ports, web)', 0 => 'presence only (fast)') . '</td><td>with "presence only" the details of the last full scan are kept</td></tr>';
    print '<tr><td>Subnet</td><td><input name="net_cidr" value="' . H($g->{net_cidr}) . '" data-role="none" size="18"></td><td>empty = automatic (' . H($auto || 'unknown') . ' on ' . H($if->{if} // '?') . ')</td></tr>';
    print '<tr><td>Offline after</td><td>' . sel('net_miss_scans', $g->{net_miss_scans}, map { ($_ => "$_ missed scan(s)") } 1 .. 5) . '</td><td>sleeping phones skip single scans</td></tr>';
    print '<tr><td>New devices</td><td>' . sel('net_alert_new', $g->{net_alert_new}, 1 => 'report to Loxone', 0 => 'do not report') . '</td><td><code>net.new_device</code> = number of new unknown devices in the last scan</td></tr>';
    print '<tr><td>Forget after</td><td>' . sel('net_prune_days', $g->{net_prune_days}, map { ($_ => "$_ days") } 7, 30, 90, 365) . '</td><td>offline devices without own settings</td></tr></table>';
    print '<button type="submit" class="w2l-btn" data-role="none">Save settings</button></form>';
    print '<h2>MAC vendor registry</h2><p>' . H($oi->{source}) . ', ' . Watch2Lox::fmt_time($oi->{updated}) . '. ' . btn('oui_update', 'Update from IEEE now') . '</p>';
}

# --- Loxone ----------------------------------------------------------------------

# [udp key, title, comment]
sub viu_rows {
    my ($st) = @_;
    my @r;
    my $det = ($c->{global}{lox_mode} // 'summary') eq 'detail';
    push @r, ['token.problem_count', 'Tokens not renewed', 'Number of token sources with a problem (0 = all OK)'];
    push @r, ["token.$_->{id}.state", "Token $_->{name}", '0 OK, 1 not renewed, 2 source missing, 3 error in log'] for $det ? @{ $c->{tokens} } : ();
    if ($c->{global}{health_enable}) {
        push @r, ['health.worst', 'LoxBerry health', '0 OK, 1 warning, 2 error, 3 healthcheck failed'];
    }
    if ($c->{global}{health_enable} && $det) {
        push @r, ['health.errors', 'LoxBerry health errors', 'Number of checks with ERROR'];
        push @r, ['health.warnings', 'LoxBerry health warnings', 'Number of checks with WARNING'];
        push @r, ["health.$_->{key}", "Health $_->{title}", '0 OK, 1 warning, 2 error, 3 unknown'] for @{ $st->{health}{checks} || [] };
        if ($c->{global}{health_metrics}) { push @r, ["health.$_->[0]", "LoxBerry $_->[1]", $_->[2]] for @Watch2Lox::METRICS; }
    }
    if ($c->{global}{net_enable}) {
        push @r, ['net.online_count', 'Network devices online', 'Number of devices online'];
        push @r, ['net.unknown_count', 'Network unknown devices', 'Online devices not marked as known'];
        push @r, ['net.new_device', 'Network new device', 'Number of new unknown devices in the last scan (resets with the next scan)'] if $c->{global}{net_alert_new};
        for my $mac (sort keys %{ $c->{devices} }) {
            my $d = $c->{devices}{$mac};
            next unless ($d->{watch} // 'off') ne 'off' && $d->{alias_id};
            push @r, $d->{watch} eq 'offline' ? ["net.$d->{alias_id}.offline", "$d->{alias} offline", "1 = $mac not in the network"]
                                              : ["net.$d->{alias_id}.online", "$d->{alias} present", "1 = $mac in the network"];
        }
    }
    return @r;
}

sub page_loxone {
    my $pre = H($c->{global}{udp_prefix});
    print '<h2>Virtual UDP Input</h2>';
    print '<p>Create a <b>Virtual UDP Input</b> on port <b>' . H($c->{global}{udp_port}) . '</b> (sender address empty), or import the generated template:</p>';
    print '<p><a class="w2l-btn" href="index.cgi?action=download_viu" data-ajax="false">Download VIU template (XML)</a> ' . btn('udp_test', 'Send UDP test') . btn('resend_all', 'Resend all values now') . '</p>';
    print '<p class="w2l-hint">Problem values use 0 = fine, so the default after a Miniserver restart never raises a false alarm. Everything is sent only when it changes. Health checks appear in the template after the first healthcheck run; re-download the template after adding token sources or watched devices.</p>';
    print '<table class="w2l-tab"><tr><th>Command recognition</th><th>Title</th><th>Meaning</th></tr>';
    print "<tr><td><code>$pre." . H($_->[0]) . '=\\v</code></td><td>' . H($_->[1]) . '</td><td>' . H($_->[2]) . '</td></tr>' for viu_rows($st);
    print '</table>';
    print '<h3>Suggested logic</h3><p><code>token.problem_count &gt; 0</code> or <code>health.worst = 2</code> &rarr; push notification. '
        . '<code>net.new_device &gt; 0</code> &rarr; "New device in the WiFi" notification. <code>net.&lt;phone&gt;.online</code> into presence logic.</p>';
}

sub page_logs {
    for my $l (['worker', 'Worker (tokens, health, UDP)'], ['netscan', 'Network scan'], ['webui', 'Web UI']) {
        my $f = "$lbplogdir/$l->[0].log";
        my @lines;
        if (open(my $fh, '<', $f)) { @lines = <$fh>; close $fh; }
        @lines = @lines[-80 .. -1] if @lines > 80;
        print "<h3>$l->[1]</h3><pre class=\"w2l-log\">" . (@lines ? H(join('', @lines)) : '(empty)') . '</pre>';
    }
}

sub css {
    return <<'CSS';
<style>
.w2l-nav{margin-bottom:16px}
.w2l-nav a{display:inline-block;padding:7px 16px;margin-right:4px;background:#e8e8e8;border:1px solid #ccc;border-radius:4px 4px 0 0;text-decoration:none;color:#333;font-size:.9em}
.w2l-nav a.active{background:#fff;border-bottom-color:#fff;font-weight:bold;color:#000}
.w2l-msg{padding:8px 12px;margin:0 0 10px;border-radius:4px}
.w2l-msg.ok{background:#e6f4e6;border:1px solid #9c9}.w2l-msg.err{background:#fbe9e9;border:1px solid #d99}
.w2l-bar{margin-bottom:10px}
.w2l-btn{display:inline-block;padding:4px 12px;margin:0 4px 4px 0;font-size:.85em;background:#e8e8e8;border:1px solid #bbb;border-radius:3px;color:#222 !important;text-decoration:none;cursor:pointer;font-weight:normal}
.w2l-btn:hover{background:#d4d4d4}.w2l-btn.on{background:#cfe3cf;border-color:#8b8}
.w2l-tab{border-collapse:collapse;width:100%;font-size:.86em}
.w2l-tab th,.w2l-tab td{border-bottom:1px solid #ddd;padding:6px 6px;text-align:left;vertical-align:top}
.w2l-tab th{background:#f2f2f2}
.w2l-tab td.act{white-space:nowrap}
.w2l-form td{padding:4px 8px;vertical-align:top;font-size:.9em}
.w2l-form td:first-child{font-weight:bold;white-space:nowrap}
.w2l-form input,.w2l-form select{padding:3px;font-size:.95em}
.b{display:inline-block;padding:1px 7px;border-radius:9px;font-size:.85em;color:#fff}
.b.green{background:#3a8a3a}.b.red{background:#c03030}.b.amber{background:#c88a10}.b.grey{background:#999}
.dot{display:inline-block;width:10px;height:10px;border-radius:5px}.dot.on{background:#3a8a3a}.dot.off{background:#bbb}
.cat{font-size:.8em;color:#666;text-transform:uppercase;letter-spacing:.03em}
.w2l-cards{display:flex;flex-wrap:wrap;gap:16px}
.w2l-card{flex:1 1 240px;border:1px solid #ddd;border-radius:6px;padding:10px 16px;background:#fafafa}
.w2l-card h3{margin:4px 0}.w2l-card .big{font-size:1.2em;margin:6px 0}
.w2l-hint{font-size:.85em;color:#666}
.w2l-log{font-size:.75em;background:#f4f4f4;border:1px solid #ddd;padding:8px;max-height:300px;overflow:auto;white-space:pre-wrap}
.w2l-foot{font-size:.75em;color:#aaa;margin-top:24px}
</style>
CSS
}
