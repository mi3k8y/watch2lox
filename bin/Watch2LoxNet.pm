#!/usr/bin/perl
# Watch2Lox - network inventory
# Finds every device in the LoxBerry subnet without root rights:
#   ARP neighbour table after a UDP/ICMP sweep (also finds devices that ignore ping),
#   reverse DNS, mDNS/Bonjour (legacy unicast queries), SSDP/UPnP, NetBIOS,
#   a short TCP port probe, HTTP titles and the IEEE MAC vendor registry.
# Then classifies each device (phone, TV, camera, smart home ...).

package Watch2LoxNet;

use strict;
use warnings;
use JSON;
use Fcntl qw(:flock);
use IO::Socket::INET;
use IO::Select;
use Socket qw(inet_aton inet_ntoa sockaddr_in AF_INET SOL_SOCKET SO_ERROR SO_BROADCAST);
use POSIX qw(strftime);
use Time::HiRes qw(time sleep);
use LoxBerry::System;

require "$lbpbindir/Watch2Lox.pm";

our $OUI_BUNDLED = "$lbpbindir/oui.txt.gz";
our $OUI_UPDATED = "$lbpdatadir/oui.txt.gz";
our $OUI_URL     = 'https://standards-oui.ieee.org/oui/oui.txt';

our @PROBE_PORTS = (22, 53, 80, 443, 445, 548, 554, 631, 1400, 1883, 5000, 7000, 8008, 8009, 8080, 8123, 8443, 9100, 10001, 62078);

my $LOG = sub { };
sub set_logger { $LOG = $_[0] if ref $_[0] eq 'CODE'; }

# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

sub which {
    my ($n) = @_;
    for my $d (qw(/usr/sbin /usr/bin /sbin /bin /usr/local/bin)) { return "$d/$n" if -x "$d/$n"; }
    return undef;
}

sub norm_mac {
    my ($m) = @_;
    $m = uc($m // '');
    $m =~ s/[^0-9A-F]//g;
    return length($m) == 12 ? join(':', $m =~ /(..)/g) : '';
}

# Locally administered bit: set by iOS/Android/Windows "private WiFi address".
sub is_random_mac {
    my ($m) = @_;
    return 0 unless $m =~ /^([0-9A-F]{2})/;
    return (hex($1) & 0x02) ? 1 : 0;
}

sub ip_num { my $n = inet_aton($_[0] // '') or return 0; return unpack('N', $n); }
sub num_ip { return inet_ntoa(pack('N', $_[0])); }

sub ip_sort { return sort { ip_num($a) <=> ip_num($b) } @_; }

# Runs $code->($item) for every item in $n forked workers. Each call returns a
# hashref (or undef); results are returned as arrayref.
sub parallel {
    my ($items, $n, $code) = @_;
    my $out = "$lbpdatadir/par.tmp.$$." . int(rand(1e6));
    unlink $out;
    my @pids;
    $n = @$items if $n > @$items;
    for my $w (0 .. $n - 1) {
        my $pid = fork();
        next unless defined $pid;
        if ($pid == 0) {
            for (my $i = $w; $i < @$items; $i += $n) {
                my $r = eval { $code->($items->[$i]) };
                next unless $r;
                if (open(my $fh, '>>', $out)) {
                    flock($fh, LOCK_EX);
                    print $fh JSON->new->utf8->encode($r), "\n";
                    close $fh;
                }
            }
            POSIX::_exit(0);
        }
        push @pids, $pid;
    }
    waitpid($_, 0) for @pids;
    my @res;
    if (open(my $fh, '<', $out)) {
        while (my $l = <$fh>) { my $r = eval { JSON->new->utf8->decode($l) } or next; push @res, $r; }
        close $fh;
    }
    unlink $out;
    return \@res;
}

# --------------------------------------------------------------------------
# Interface / subnet
# --------------------------------------------------------------------------

# Returns { if, ip, prefix, gw, mac } of the interface carrying the default route.
sub iface_info {
    my %r;
    my $ip = which('ip');
    unless ($ip) {
        # Fallback without iproute2: /proc/net/route + LoxBerry's own IP (assumes /24).
        if (open(my $fh, '<', '/proc/net/route')) {
            while (my $l = <$fh>) {
                my @f = split /\s+/, $l;
                next unless @f > 3 && $f[1] eq '00000000' && $f[2] ne '00000000';
                $r{if} = $f[0]; $r{gw} = inet_ntoa(pack('V', hex $f[2])); last;
            }
            close $fh;
        }
        $r{ip} = LoxBerry::System::get_localip();
        $r{prefix} = 24;
        if ($r{if} && open(my $fh, '<', "/sys/class/net/$r{if}/address")) { my $m = <$fh>; close $fh; $r{mac} = norm_mac($m); }
        return \%r;
    }
    my $def = `$ip -4 route show default 2>/dev/null`;
    if ($def =~ /default via (\S+) dev (\S+)/) { $r{gw} = $1; $r{if} = $2; }
    my @a = `$ip -o -4 addr show 2>/dev/null`;
    for my $l (@a) {
        next unless $l =~ /^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)\/(\d+)/;
        my ($if, $addr, $pre) = ($1, $2, $3);
        next if $if eq 'lo' || $if =~ /^(tailscale|docker|veth|br-)/;
        next if $r{if} && $if ne $r{if};
        $r{if} //= $if; $r{ip} = $addr; $r{prefix} = $pre;
        last;
    }
    if ($r{if} && open(my $fh, '<', "/sys/class/net/$r{if}/address")) { my $m = <$fh>; close $fh; $r{mac} = norm_mac($m); }
    return \%r;
}

# Host addresses of "a.b.c.d/nn" (max 1024 hosts).
sub cidr_hosts {
    my ($cidr) = @_;
    return () unless ($cidr // '') =~ /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/;
    my ($base, $len) = ($1, $2);
    $len = 22 if $len < 22;
    return () if $len > 30;
    my $mask = $len == 0 ? 0 : (0xFFFFFFFF << (32 - $len)) & 0xFFFFFFFF;
    my $net  = ip_num($base) & $mask;
    my $bc   = $net | (~$mask & 0xFFFFFFFF);
    return map { num_ip($_) } ($net + 1 .. $bc - 1);
}

sub scan_cidr {
    my ($c, $if) = @_;
    my $cfg = $c->{global}{net_cidr} // '';
    return $cfg if $cfg =~ /^\d+\.\d+\.\d+\.\d+\/\d+$/;
    return '' unless $if->{ip};
    my $len = $if->{prefix} // 24;
    $len = 22 if $len < 22;
    my $mask = (0xFFFFFFFF << (32 - $len)) & 0xFFFFFFFF;
    return num_ip(ip_num($if->{ip}) & $mask) . "/$len";
}

# --------------------------------------------------------------------------
# Discovery: sweep + neighbour table
# --------------------------------------------------------------------------

sub udp_sweep {
    my ($hosts) = @_;
    my $s = IO::Socket::INET->new(Proto => 'udp') or return;
    for my $ip (@$hosts) {
        my $a = inet_aton($ip) or next;
        send($s, "w2l", 0, sockaddr_in(9, $a));
    }
    close $s;
}

sub ping_sweep {
    my ($hosts) = @_;
    my $ping = which('ping') or return {};
    my $r = parallel($hosts, 32, sub {
        my ($ip) = @_;
        my $rc = system("$ping -c1 -W1 -q $ip >/dev/null 2>&1");
        return $rc == 0 ? { ip => $ip } : undef;
    });
    return { map { $_->{ip} => 1 } @$r };
}

# ip -> { mac, state }
sub neighbours {
    my ($if) = @_;
    my %n;
    my $ip = which('ip');
    if ($ip) {
        for my $l (`$ip -4 neigh show 2>/dev/null`) {
            next unless $l =~ /^(\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+).*?lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)/;
            next if $if && $2 ne $if;
            $n{$1} = { mac => norm_mac($3), state => uc($4) };
        }
        return \%n if %n;
    }
    if (open(my $fh, '<', '/proc/net/arp')) {
        <$fh>;
        while (my $l = <$fh>) {
            my ($a, undef, $fl, $m, undef, $dev) = split /\s+/, $l;
            next unless hex($fl) & 2;
            next if $if && $dev ne $if;
            $n{$a} = { mac => norm_mac($m), state => 'REACHABLE' };
        }
        close $fh;
    }
    return \%n;
}

# --------------------------------------------------------------------------
# Minimal DNS packet handling (for mDNS)
# --------------------------------------------------------------------------

sub dns_name_enc {
    my ($n) = @_;
    my $o = '';
    for my $l (split /\./, $n) { $o .= chr(length $l) . $l; }
    return $o . "\0";
}

sub dns_query {
    my ($id, @q) = @_;
    my $p = pack('n6', $id, 0, scalar(@q), 0, 0, 0);
    for my $q (@q) { $p .= dns_name_enc($q->[0]) . pack('nn', $q->[1], 1 | ($q->[2] ? 0x8000 : 0)); }
    return $p;
}

sub dns_read_name {
    my ($buf, $off) = @_;
    my @l; my $jumped = 0; my $end; my $guard = 0;
    while ($off < length($buf) && $guard++ < 64) {
        my $len = ord(substr($buf, $off, 1));
        if ($len == 0) { $off++; last; }
        if (($len & 0xC0) == 0xC0) {
            my $ptr = unpack('n', substr($buf, $off, 2)) & 0x3FFF;
            $end = $off + 2 unless $jumped;
            $jumped = 1; $off = $ptr; next;
        }
        push @l, substr($buf, $off + 1, $len);
        $off += 1 + $len;
    }
    return (join('.', @l), $jumped ? $end : $off);
}

# Returns list of { name, type, ptr | target,port | txt | a }
sub dns_parse {
    my ($buf) = @_;
    return () if length($buf) < 12;
    my ($id, $fl, $qd, $an, $ns, $ar) = unpack('n6', $buf);
    my $off = 12;
    for (1 .. $qd) { (undef, $off) = dns_read_name($buf, $off); $off += 4; }
    my @rr;
    for (1 .. $an + $ns + $ar) {
        last if $off >= length($buf);
        my $name; ($name, $off) = dns_read_name($buf, $off);
        last if $off + 10 > length($buf);
        my ($type, $class, $ttl, $rdl) = unpack('nnNn', substr($buf, $off, 10));
        $off += 10;
        my $rd0 = $off;
        my %r = (name => $name, type => $type);
        if    ($type == 12) { ($r{ptr}) = dns_read_name($buf, $rd0); }
        elsif ($type == 33) { ($r{prio}, $r{weight}, $r{port}) = unpack('nnn', substr($buf, $rd0, 6)); ($r{target}) = dns_read_name($buf, $rd0 + 6); }
        elsif ($type == 1 && $rdl == 4) { $r{a} = inet_ntoa(substr($buf, $rd0, 4)); }
        elsif ($type == 16) {
            my @t; my $p = $rd0;
            while ($p < $rd0 + $rdl) { my $l = ord(substr($buf, $p, 1)); push @t, substr($buf, $p + 1, $l) if $l; $p += 1 + $l; }
            $r{txt} = \@t;
        }
        push @rr, \%r;
        $off = $rd0 + $rdl;
    }
    return @rr;
}

sub ascii {
    my ($s) = @_;
    return '' unless defined $s;
    utf8::decode($s);
    $s =~ s/[\x{2018}\x{2019}]/'/g;
    $s =~ tr/\x{e1}\x{e4}\x{10d}\x{10f}\x{e9}\x{11b}\x{ed}\x{148}\x{f3}\x{f6}\x{159}\x{161}\x{165}\x{fa}\x{16f}\x{fc}\x{fd}\x{17e}\x{c1}\x{10c}\x{10e}\x{c9}\x{11a}\x{cd}\x{147}\x{d3}\x{158}\x{160}\x{164}\x{da}\x{16e}\x{dd}\x{17d}/aacdeeinoorstuuuyzACDEEINORSTUUYZ/;
    $s =~ s/[^\x20-\x7E]//g;
    $s =~ s/\s+/ /g; $s =~ s/^\s+|\s+$//g;
    return $s;
}

# mDNS: one legacy-unicast socket (avahi on LoxBerry already owns port 5353).
# Responders answer unicast to our ephemeral port. Returns ip -> { hostname, services{}, names[], txt{} }
sub mdns_discover {
    my ($hosts, $wait) = @_;
    $wait ||= 2.5;
    my %d;
    my $s = IO::Socket::INET->new(Proto => 'udp', LocalPort => 0) or return \%d;
    my $mc = sockaddr_in(5353, inet_aton('224.0.0.251'));
    my $sel = IO::Select->new($s);
    my %seen_types;
    my $collect = sub {
        my ($until) = @_;
        while ((my $left = $until - time()) > 0) {
            last unless $sel->can_read($left);
            my $buf;
            my $from = recv($s, $buf, 9000, 0) or next;
            my (undef, $a) = sockaddr_in($from);
            my $ip = inet_ntoa($a);
            my $e = $d{$ip} ||= { services => {}, names => [], txt => {} };
            for my $r (dns_parse($buf)) {
                if ($r->{type} == 12) {
                    if ($r->{name} eq '_services._dns-sd._udp.local') { $seen_types{ $r->{ptr} } = 1; $e->{services}{ $r->{ptr} } ||= 1; }
                    elsif ($r->{name} =~ /in-addr\.arpa$/)            { $e->{hostname} = $r->{ptr}; }
                    elsif ($r->{name} =~ /^_/) {
                        $e->{services}{ $r->{name} } ||= 1;
                        my $inst = $r->{ptr}; $inst =~ s/\.\Q$r->{name}\E$//;
                        push @{ $e->{names} }, ascii($inst) unless grep { $_ eq ascii($inst) } @{ $e->{names} };
                    }
                }
                elsif ($r->{type} == 33 && $r->{target}) { $e->{hostname} //= $r->{target}; }
                elsif ($r->{type} == 16) {
                    for my $kv (@{ $r->{txt} || [] }) {
                        next unless $kv =~ /^(md|model|fn|ty|usb_MFG|usb_MDL|am|rpMd|manufacturer|vendor|product|deviceid|id)=(.+)$/i;
                        $e->{txt}{ lc $1 } //= ascii($2);
                    }
                }
                elsif ($r->{type} == 1 && $r->{a} && $r->{a} ne $ip && $d{ $r->{a} }) { }
            }
        }
    };
    # 1) service enumeration (multicast) and 2) reverse lookup per host (unicast to the host)
    send($s, dns_query(0, ['_services._dns-sd._udp.local', 12, 1]), 0, $mc);
    for my $ip (@$hosts) {
        my $rev = join('.', reverse split /\./, $ip) . '.in-addr.arpa';
        send($s, dns_query(0, [$rev, 12, 1]), 0, sockaddr_in(5353, inet_aton($ip)));
    }
    $collect->(time() + $wait);
    # 3) instances of every service type seen
    my @types = grep { /^_[^.]+\._(tcp|udp)\.local$/ } keys %seen_types;
    for (my $i = 0; $i < @types; $i += 8) {
        my @q = map { [$_, 12, 1] } @types[$i .. ($i + 7 < $#types ? $i + 7 : $#types)];
        send($s, dns_query(0, @q), 0, $mc);
    }
    $collect->(time() + $wait) if @types;
    close $s;
    for my $e (values %d) {
        $e->{hostname} =~ s/\.$// if $e->{hostname};
        $e->{services} = [ sort grep { $_ ne '_services._dns-sd._udp.local' } keys %{ $e->{services} } ];
        s/\.local$// for @{ $e->{services} };
    }
    return \%d;
}

# SSDP / UPnP: ip -> { server, st[], location, friendlyName, manufacturer, modelName, modelDescription }
sub ssdp_discover {
    my ($wait) = @_;
    $wait ||= 3;
    my %d;
    my $s = IO::Socket::INET->new(Proto => 'udp', LocalPort => 0) or return \%d;
    my $msg = "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n";
    my $to = sockaddr_in(1900, inet_aton('239.255.255.250'));
    send($s, $msg, 0, $to); sleep 0.3; send($s, $msg, 0, $to);
    my $sel = IO::Select->new($s);
    my $until = time() + $wait;
    while ((my $left = $until - time()) > 0) {
        last unless $sel->can_read($left);
        my $buf;
        my $from = recv($s, $buf, 4096, 0) or next;
        my (undef, $a) = sockaddr_in($from);
        my $ip = inet_ntoa($a);
        my $e = $d{$ip} ||= { st => [] };
        my %h = map { lc($1) => $2 } ($buf =~ /^([A-Za-z\-]+):\s*(.*?)\r?$/mg);
        $e->{server}   //= ascii($h{server}) if $h{server};
        $e->{location} //= $h{location} if $h{location} && $h{location} =~ m{^http://\Q$ip\E[:/]};
        push @{ $e->{st} }, $h{st} if $h{st} && !grep { $_ eq $h{st} } @{ $e->{st} };
    }
    close $s;
    my @loc = map { { ip => $_, url => $d{$_}{location} } } grep { $d{$_}{location} } keys %d;
    my $r = parallel(\@loc, 8, sub {
        my ($x) = @_;
        my $body = http_get($x->{url}, 3, 65536) // return undef;
        my %o = (ip => $x->{ip});
        for my $k (qw(friendlyName manufacturer modelName modelDescription modelNumber)) {
            $o{$k} = ascii($1) if $body =~ /<$k>\s*([^<]{1,120}?)\s*<\/$k>/i;
        }
        return \%o;
    });
    for my $x (@$r) { my $ip = delete $x->{ip}; %{ $d{$ip} } = (%{ $d{$ip} }, %$x); }
    for my $e (values %d) { @{ $e->{st} } = grep { !/^uuid:/ } @{ $e->{st} }; }
    return \%d;
}

# NetBIOS node status (Windows PCs, NAS, Samba): ip -> name
sub nbns_discover {
    my ($hosts, $wait) = @_;
    $wait ||= 1.5;
    my %d;
    my $s = IO::Socket::INET->new(Proto => 'udp', LocalPort => 0) or return \%d;
    my $enc = join('', map { chr(65 + (ord($_) >> 4)) . chr(65 + (ord($_) & 15)) } split //, "*" . ("\0" x 15));
    my $q = pack('n6', 0x5732, 0, 1, 0, 0, 0) . chr(32) . $enc . "\0" . pack('nn', 0x21, 1);
    for my $ip (@$hosts) { my $a = inet_aton($ip) or next; send($s, $q, 0, sockaddr_in(137, $a)); }
    my $sel = IO::Select->new($s);
    my $until = time() + $wait;
    while ((my $left = $until - time()) > 0) {
        last unless $sel->can_read($left);
        my $buf;
        my $from = recv($s, $buf, 2048, 0) or next;
        my (undef, $a) = sockaddr_in($from);
        next if length($buf) < 57;
        my (undef, $off) = dns_read_name($buf, 12);
        $off += 10;
        my $n = ord(substr($buf, $off, 1)); $off++;
        for (1 .. $n) {
            last if $off + 18 > length($buf);
            my $name = substr($buf, $off, 15); my $suf = ord(substr($buf, $off + 15, 1));
            my $fl = unpack('n', substr($buf, $off + 16, 2));
            $off += 18;
            next unless $suf == 0 && !($fl & 0x8000);
            $name =~ s/\s+$//;
            $d{ inet_ntoa($a) } = ascii($name);
            last;
        }
    }
    close $s;
    return \%d;
}

# Non-blocking TCP connect to several ports at once. Returns list of open ports.
sub probe_ports {
    my ($ip, $ports, $timeout) = @_;
    my %s;
    for my $p (@$ports) {
        my $so = IO::Socket::INET->new(PeerAddr => $ip, PeerPort => $p, Proto => 'tcp', Blocking => 0) or next;
        $s{$p} = $so;
    }
    my %by = map { fileno($s{$_}) => $_ } keys %s;
    my $sel = IO::Select->new(values %s);
    my @open;
    my $until = time() + $timeout;
    while ($sel->count && (my $left = $until - time()) > 0) {
        my @w = $sel->can_write($left) or last;
        for my $so (@w) {
            my $err = unpack('i', getsockopt($so, SOL_SOCKET, SO_ERROR) // pack('i', 1));
            push @open, $by{ fileno($so) } unless $err;
            $sel->remove($so);
        }
    }
    close $_ for values %s;
    return sort { $a <=> $b } @open;
}

# Tiny HTTP GET without LWP (fast to load in forked workers). Returns body or undef.
sub http_get {
    my ($url, $timeout, $max) = @_;
    return undef unless $url =~ m{^http://([^/:]+)(?::(\d+))?(/.*)?$};
    my ($host, $port, $path) = ($1, $2 || 80, $3 || '/');
    my $body;
    eval {
        local $SIG{ALRM} = sub { die "timeout\n" };
        alarm($timeout || 3);
        my $s = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'tcp', Timeout => $timeout || 3) or die;
        print $s "GET $path HTTP/1.0\r\nHost: $host\r\nUser-Agent: watch2lox\r\nConnection: close\r\n\r\n";
        my $buf = ''; my $n;
        while (($n = sysread($s, my $chunk, 8192)) && length($buf) < ($max || 65536)) { $buf .= $chunk; }
        close $s;
        alarm 0;
        $body = $buf;
    };
    alarm 0;
    return $body;
}

sub http_info {
    my ($ip, $port) = @_;
    my $r = http_get("http://$ip:$port/", 2, 32768) // return {};
    my %o;
    $o{http_server} = ascii($1) if $r =~ /^Server:\s*([^\r\n]{1,80})/mi;
    $o{http_title}  = ascii($1) if $r =~ /<title[^>]*>\s*([^<]{1,80}?)\s*<\/title>/i;
    $o{http_realm}  = ascii($1) if $r =~ /^WWW-Authenticate:.*realm="([^"]{1,60})"/mi;
    return \%o;
}

# Per host: reverse DNS, port probe, HTTP banner.
sub host_details {
    my ($hosts, $deep) = @_;
    my $r = parallel($hosts, 16, sub {
        my ($ip) = @_;
        my %o = (ip => $ip);
        eval {
            local $SIG{ALRM} = sub { die "timeout\n" };
            alarm 3;
            my $n = gethostbyaddr(inet_aton($ip), AF_INET);
            alarm 0;
            $o{dns} = $n if $n && $n ne $ip;
        };
        alarm 0;
        if ($deep) {
            my @p = probe_ports($ip, \@PROBE_PORTS, 1.2);
            $o{ports} = \@p;
            for my $p (80, 8080) {
                next unless grep { $_ == $p } @p;
                my $h = http_info($ip, $p);
                %o = (%o, %$h);
                last if $h->{http_title} || $h->{http_server};
            }
        }
        return \%o;
    });
    return { map { $_->{ip} => $_ } @$r };
}

# --------------------------------------------------------------------------
# MAC vendor registry
# --------------------------------------------------------------------------

sub oui_file { return (-s $OUI_UPDATED ? $OUI_UPDATED : $OUI_BUNDLED); }

sub oui_info {
    my $f = oui_file();
    return { file => $f, updated => (stat $f)[9], source => ($f eq $OUI_UPDATED ? 'downloaded from IEEE' : 'bundled with the plugin') };
}

# Returns prefix -> vendor for the given MACs (streams the gz file once).
sub oui_lookup {
    my (@macs) = @_;
    my %want;
    for my $m (@macs) { (my $p = $m) =~ s/://g; $want{ substr($p, 0, 6) } = 1 if length $p >= 6; }
    my %r;
    return \%r unless %want;
    require IO::Uncompress::Gunzip;
    my $z = IO::Uncompress::Gunzip->new(oui_file()) or return \%r;
    while (my $l = $z->getline) {
        my $k = substr($l, 0, 6);
        next unless $want{$k};
        chomp $l;
        $r{$k} = substr($l, 7);
        last if keys(%r) == keys(%want);
    }
    $z->close;
    return \%r;
}

sub vendor_short {
    my ($n) = @_;
    $n //= '';
    $n =~ s/,\s*CO\.?,?\s*LTD\.?$//i;
    for (1 .. 3) {
        my $o = $n;
        $n =~ s/[,.]?\s+(co\.?,?\s*ltd\.?|corporation|corp\.?|inc\.?|incorporated|limited|ltd\.?|llc|gmbh(\s*&\s*co\.?\s*kg)?|ag|s\.?a\.?|s\.?r\.?o\.?|b\.?v\.?|oy|ab|as|a\/s|kg|plc|pty|company|co)\.?$//i;
        $n =~ s/^\s+|[\s,]+$//g;
        last if $n eq $o;
    }
    return substr(ascii($n), 0, 48);
}

# Downloads the current IEEE MA-L registry. Returns ($ok, $count_or_error).
sub oui_update {
    require LWP::UserAgent;
    require IO::Compress::Gzip;
    my $ua = LWP::UserAgent->new(timeout => 60, agent => 'Mozilla/5.0 (X11; Linux armv7l) watch2lox');
    my $res = $ua->get($OUI_URL);
    return (0, 'download failed: ' . $res->status_line) unless $res->is_success;
    my %o;
    for my $l (split /\r?\n/, $res->decoded_content // $res->content) {
        next unless $l =~ /^\s*([0-9A-F]{2})-([0-9A-F]{2})-([0-9A-F]{2})\s+\(hex\)\s+(.+?)\s*$/;
        $o{"$1$2$3"} = vendor_short($4);
    }
    return (0, 'downloaded file contains no vendor entries') if keys(%o) < 10000;
    my $tmp = "$OUI_UPDATED.tmp";
    my $z = IO::Compress::Gzip->new($tmp) or return (0, 'cannot write vendor file');
    $z->print("$_\t$o{$_}\n") for sort keys %o;
    $z->close;
    rename($tmp, $OUI_UPDATED) or return (0, 'cannot replace vendor file');
    return (1, scalar keys %o);
}

# --------------------------------------------------------------------------
# Devices referenced by other plugins / LoxBerry itself
# --------------------------------------------------------------------------

# ip -> { label, plugins[] }
sub known_ips {
    my %k;
    my %ms = LoxBerry::System::get_miniservers();
    for my $n (keys %ms) {
        my $ip = $ms{$n}{IPAddress} or next;
        $k{$ip}{label} = 'Loxone Miniserver ' . ($ms{$n}{Name} // $n);
        $k{$ip}{cat} = 'smarthome';
    }
    my $h = Watch2Lox::lbhome();
    my $ic = Watch2Lox::load_json("$h/config/plugins/instar2lox/instar2lox.json", {});
    for my $cam (@{ $ic->{cameras} || [] }) {
        next unless $cam->{ip};
        $k{ $cam->{ip} }{label} //= "INSTAR camera '$cam->{name}'";
        $k{ $cam->{ip} }{cat} //= 'camera';
    }
    # Generic: every IPv4 written in another plugin's configuration.
    for my $p (LoxBerry::System::get_plugins()) {
        my $f = $p->{PLUGINDB_FOLDER} or next;
        next if $f eq 'watch2lox';
        my $title = $p->{PLUGINDB_TITLE} // $f;
        for my $file (glob("$h/config/plugins/$f/*")) {
            next unless -f $file && -s _ < 1_000_000 && $file =~ /\.(json|cfg|ini|conf|yaml|yml|txt)$/i;
            open(my $fh, '<', $file) or next;
            local $/; my $raw = <$fh>; close $fh;
            my %seen;
            for my $ip ($raw =~ /\b((?:\d{1,3}\.){3}\d{1,3})\b/g) {
                next if $seen{$ip}++ || $ip =~ /^(0|127|255)\./ || $ip =~ /\.(0|255)$/;
                push @{ $k{$ip}{plugins} }, $title unless grep { $_ eq $title } @{ $k{$ip}{plugins} || [] };
            }
        }
    }
    return \%k;
}

# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------

our %CAT_TEXT = (
    phone => 'Phone / tablet', computer => 'Computer', media => 'TV / media', speaker => 'Speaker / audio',
    camera => 'Camera', smarthome => 'Smart home', appliance => 'Home appliance', iot => 'IoT module',
    network => 'Network', printer => 'Printer', nas => 'NAS / server', console => 'Game console',
    vehicle => 'Car / charger', energy => 'Energy / PV', unknown => 'Unknown',
);

# [regex on vendor, category, description]
my @VENDOR_RULES = (
    [qr/Loxone/i,                            'smarthome', 'Loxone device'],
    [qr/INSTAR/i,                            'camera',    'INSTAR IP camera'],
    [qr/Philips Lighting|Signify/i,          'smarthome', 'Philips Hue Bridge'],
    [qr/Sonos/i,                             'speaker',   'Sonos speaker'],
    [qr/Espressif/i,                         'iot',       'ESP8266/ESP32 WiFi module (smart plug, sensor, diffuser ...)'],
    [qr/Tuya/i,                              'iot',       'Tuya smart device'],
    [qr/Allterco|Shelly/i,                   'smarthome', 'Shelly relay / sensor'],
    [qr/Roborock|Rockrobo/i,                 'appliance', 'Roborock vacuum robot'],
    [qr/Dreame/i,                            'appliance', 'Dreame vacuum robot'],
    [qr/Ecovacs/i,                           'appliance', 'Ecovacs vacuum robot'],
    [qr/Lumi United|Aqara/i,                 'smarthome', 'Aqara / Xiaomi smart home'],
    [qr/Xiaomi|Yeelink|Chuangmi/i,           'smarthome', 'Xiaomi device'],
    [qr/BSH Hausger|Bosch Siemens Haus/i,    'appliance', 'Bosch / Siemens home appliance (Home Connect)'],
    [qr/Miele/i,                             'appliance', 'Miele home appliance'],
    [qr/Netatmo/i,                           'smarthome', 'Netatmo device'],
    [qr/Ring\b/i,                            'camera',    'Ring doorbell / camera'],
    [qr/Hikvision|Dahua|Reolink|Axis Comm|Ubiquiti.*Video/i, 'camera', 'IP camera'],
    [qr/Ubiquiti/i,                          'network',   'Ubiquiti UniFi device'],
    [qr/AVM\b|AVM Audiovisuelles/i,          'network',   'AVM FRITZ! device'],
    [qr/TP-LINK|TP-Link/i,                   'network',   'TP-Link device'],
    [qr/Netgear|Zyxel|MikroTik|Routerboard|Linksys|D-Link|ASUSTek.*Router|Cisco|Aruba|Huawei.*Device|Draytek|Edimax|Tenda|Mercusys/i, 'network', 'network device'],
    [qr/Synology/i,                          'nas',       'Synology NAS'],
    [qr/QNAP/i,                              'nas',       'QNAP NAS'],
    [qr/Western Digital/i,                   'nas',       'WD storage'],
    [qr/Raspberry Pi/i,                      'computer',  'Raspberry Pi'],
    [qr/Hewlett|HP Inc/i,                    'printer',   'HP device (printer?)'],
    [qr/Brother/i,                           'printer',   'Brother printer'],
    [qr/Canon/i,                             'printer',   'Canon printer / camera'],
    [qr/Seiko Epson|Epson/i,                 'printer',   'Epson printer'],
    [qr/Kyocera|Lexmark|Xerox|Ricoh/i,       'printer',   'printer'],
    [qr/Amazon/i,                            'speaker',   'Amazon Echo / Fire TV / Kindle'],
    [qr/Google|Nest Labs/i,                  'media',     'Google / Nest device'],
    [qr/Apple/i,                             'phone',     'Apple device'],
    [qr/Samsung/i,                           'phone',     'Samsung device (phone, TV, appliance)'],
    [qr/LG Electronics|LG Innotek/i,         'media',     'LG device (TV?)'],
    [qr/Sony Interactive/i,                  'console',   'Sony PlayStation'],
    [qr/Nintendo/i,                          'console',   'Nintendo console'],
    [qr/Microsoft/i,                         'computer',  'Microsoft device (Surface, Xbox)'],
    [qr/Sony/i,                              'media',     'Sony device'],
    [qr/Panasonic|Philips|TPV Display|Vestel|Hisense|TCL|Skyworth|Sharp|Toshiba|Grundig|Roku|Arcadyan.*TV/i, 'media', 'TV / media device'],
    [qr/Denon|Marantz|Yamaha|Bose|Harman|Bang|Teufel|Sennheiser|Bluesound|Lenbrook|Libratone|Devialet|Onkyo|Pioneer/i, 'speaker', 'audio device'],
    [qr/Huawei|Honor|OnePlus|Oppo|Vivo|Motorola|Realme|Nothing Tech|Fairphone|HMD Global|Nokia Mobile|Xiaomi Comm/i, 'phone', 'phone / tablet'],
    [qr/Garmin|Fitbit|Withings/i,            'iot',       'wearable / health device'],
    [qr/Tesla|BMW|Bayerische Motoren|Volkswagen|Wallbox|Easee|Keba|go-e|ABL/i, 'vehicle', 'car or wallbox'],
    [qr/Growatt|SMA Solar|Fronius|Huawei.*Digital Power|SolarEdge|Victron|Kostal|GoodWe|Shenzhen.*Solar|Sungrow/i, 'energy', 'PV inverter / energy device'],
    [qr/Intel|Realtek|Liteon|Lite-On|AzureWave|Hon Hai|Foxconn|Qualcomm|MediaTek|Broadcom|Gigabyte|ASUSTek|Micro-Star|Dell|Lenovo|Acer|Wistron|Compal|Quanta|Chicony|Murata|Universal Global/i, 'computer', 'PC / notebook network adapter'],
    [qr/Texas Instruments|Silicon Lab|Nordic Semi|Microchip|Seeed|Shenzhen|Hangzhou|Beijing|Guangdong/i, 'iot', 'embedded WiFi module'],
);

# [regex on hostname / mDNS / NetBIOS names, category, description]
my @NAME_RULES = (
    [qr/iphone/i,                        'phone',     'Apple iPhone'],
    [qr/ipad/i,                          'phone',     'Apple iPad'],
    [qr/macbook|imac|mac-?mini|mac-?studio|macpro/i, 'computer', 'Apple Mac'],
    [qr/apple-?tv/i,                     'media',     'Apple TV'],
    [qr/homepod/i,                       'speaker',   'Apple HomePod'],
    [qr/apple-?watch/i,                  'phone',     'Apple Watch'],
    [qr/galaxy|sm-[a-z]\d|android|pixel|redmi|poco|oneplus|huawei|honor|moto|xperia/i, 'phone', 'Android phone / tablet'],
    [qr/chromecast/i,                    'media',     'Google Chromecast'],
    [qr/google-?home|nest-?(mini|audio|hub)/i, 'speaker', 'Google Nest speaker'],
    [qr/echo|alexa|amazon-/i,            'speaker',   'Amazon Echo'],
    [qr/fire-?tv|aft[a-z]/i,             'media',     'Amazon Fire TV'],
    [qr/shelly/i,                        'smarthome', 'Shelly relay / sensor'],
    [qr/tasmota/i,                       'smarthome', 'Tasmota device'],
    [qr/esphome|^esp[-_]|espressif/i,    'iot',       'ESP8266/ESP32 module'],
    [qr/genie|rituals/i,                 'smarthome', 'Rituals Perfume Genie'],
    [qr/roborock|rockrobo|roidmi|viomi/i,'appliance', 'vacuum robot'],
    [qr/loxberry/i,                      'smarthome', 'LoxBerry'],
    [qr/loxone|miniserver/i,             'smarthome', 'Loxone Miniserver'],
    [qr/instar|^in-?\d{4}/i,             'camera',    'INSTAR IP camera'],
    [qr/philips-?hue|^hue/i,             'smarthome', 'Philips Hue'],
    [qr/sonos/i,                         'speaker',   'Sonos speaker'],
    [qr/fritz/i,                         'network',   'AVM FRITZ!'],
    [qr/unifi|^u6|^uap|^usw|^udm/i,      'network',   'Ubiquiti UniFi'],
    [qr/growatt|shine/i,                 'energy',    'Growatt PV (ShineWiFi)'],
    [qr/tesla/i,                         'vehicle',   'Tesla'],
    [qr/playstation|^ps[45]/i,           'console',   'Sony PlayStation'],
    [qr/xbox/i,                          'console',   'Microsoft Xbox'],
    [qr/nintendo|switch/i,               'console',   'Nintendo Switch'],
    [qr/printer|^(hp|brn|epson|canon)[0-9a-f]/i, 'printer', 'printer'],
    [qr/synology|diskstation|^ds\d{3}/i, 'nas',       'Synology NAS'],
    [qr/qnap/i,                          'nas',       'QNAP NAS'],
    [qr/(desktop|laptop|notebook)-[a-z0-9]{5,}|-pc\b|thinkpad|surface/i, 'computer', 'Windows PC'],
    [qr/raspberrypi|^pi\d?\b/i,          'computer',  'Raspberry Pi'],
    [qr/homeassistant|hassio/i,          'smarthome', 'Home Assistant'],
    [qr/tv|bravia|webos|tizen|vidaa|androidtv/i, 'media', 'Smart TV'],
);

# [mDNS service, category, description]
my @SERVICE_RULES = (
    ['_googlecast._tcp',       'media',     'Google Cast device'],
    ['_airplay._tcp',          'media',     'AirPlay receiver'],
    ['_raop._tcp',             'speaker',   'AirPlay speaker'],
    ['_hue._tcp',              'smarthome', 'Philips Hue Bridge'],
    ['_sonos._tcp',            'speaker',   'Sonos speaker'],
    ['_spotify-connect._tcp',  'speaker',   'Spotify Connect speaker'],
    ['_amzn-wplay._tcp',       'media',     'Amazon Fire TV'],
    ['_amzn-alexa._tcp',       'speaker',   'Amazon Echo'],
    ['_shelly._tcp',           'smarthome', 'Shelly relay / sensor'],
    ['_esphomelib._tcp',       'iot',       'ESPHome device'],
    ['_home-assistant._tcp',   'smarthome', 'Home Assistant'],
    ['_hap._tcp',              'smarthome', 'HomeKit accessory'],
    ['_matter._tcp',           'smarthome', 'Matter device'],
    ['_matterc._udp',          'smarthome', 'Matter device (commissionable)'],
    ['_miio._udp',             'smarthome', 'Xiaomi miIO device'],
    ['_ipp._tcp',              'printer',   'network printer'],
    ['_ipps._tcp',             'printer',   'network printer'],
    ['_printer._tcp',          'printer',   'network printer'],
    ['_pdl-datastream._tcp',   'printer',   'network printer'],
    ['_scanner._tcp',          'printer',   'scanner'],
    ['_uscan._tcp',            'printer',   'scanner'],
    ['_companion-link._tcp',   'phone',     'Apple iPhone / iPad / Mac'],
    ['_apple-mobdev2._tcp',    'phone',     'Apple iPhone / iPad'],
    ['_rdlink._tcp',           'phone',     'Apple iPhone / iPad'],
    ['_adisk._tcp',            'nas',       'Time Machine disk'],
    ['_afpovertcp._tcp',       'nas',       'file server (AFP)'],
    ['_smb._tcp',              'computer',  'computer / NAS with file sharing'],
    ['_device-info._tcp',      '',          ''],
    ['_workstation._tcp',      'computer',  'Linux computer'],
    ['_ssh._tcp',              'computer',  'computer (SSH)'],
    ['_mqtt._tcp',             'smarthome', 'MQTT broker'],
    ['_rtsp._tcp',             'camera',    'camera / streaming device'],
    ['_axis-video._tcp',       'camera',    'IP camera'],
    ['_nvstream._tcp',         'computer',  'gaming PC'],
    ['_androidtvremote2._tcp', 'media',     'Android / Google TV'],
    ['_viziocast._tcp',        'media',     'Smart TV'],
    ['_lg-smart-device._tcp',  'media',     'LG Smart TV'],
);

my %PORT_RULES = (
    62078 => ['phone',     'Apple iPhone / iPad'],
    8009  => ['media',     'Google Cast device'],
    1400  => ['speaker',   'Sonos speaker'],
    554   => ['camera',    'camera (RTSP stream)'],
    9100  => ['printer',   'network printer'],
    631   => ['printer',   'network printer (IPP)'],
    8123  => ['smarthome', 'Home Assistant'],
    1883  => ['smarthome', 'MQTT broker'],
    10001 => ['network',   'Ubiquiti device'],
    548   => ['nas',       'file server (AFP)'],
);

# Apple model identifiers in mDNS TXT records (model=..., rpMd=..., am=...).
sub apple_model {
    my ($m) = @_;
    return undef unless $m;
    return 'iPhone'           if $m =~ /^iPhone/i;
    return 'iPad'             if $m =~ /^iPad/i;
    return 'Apple TV'         if $m =~ /^AppleTV/i;
    return 'HomePod'          if $m =~ /^AudioAccessory/i;
    return 'MacBook'          if $m =~ /^MacBook/i;
    return 'iMac'             if $m =~ /^iMac/i;
    return 'Mac mini'         if $m =~ /^Macmini/i;
    return 'Mac'              if $m =~ /^Mac/i;
    return 'Apple Watch'      if $m =~ /^Watch/i;
    return undef;
}

sub classify {
    my ($d, $ctx) = @_;
    my (%score, %desc, %vdesc);
    my $add = sub {
        my ($cat, $text, $w, $isvendor) = @_;
        return unless $cat;
        $score{$cat} += $w;
        if ($isvendor) { $vdesc{$cat} = $text; return; }
        $desc{$cat} = $text if !$desc{$cat} || $w >= ($desc{"_w$cat"} // 0);
        $desc{"_w$cat"} = $w if $w >= ($desc{"_w$cat"} // 0);
    };
    my $ip = $d->{ip} // '';
    if ($ctx->{self_ip} && $ip eq $ctx->{self_ip}) { return ('smarthome', 'LoxBerry (this device)', ''); }
    my $k = $ctx->{known}{$ip};
    $add->($k->{cat}, $k->{label}, 100) if $k && $k->{label};
    $add->('network', 'Router / internet gateway' . ($d->{vendor} ? " ($d->{vendor})" : ''), 60) if $ctx->{gw} && $ip eq $ctx->{gw};

    my $txt = $d->{mdns_txt} || {};
    my $am = apple_model($txt->{model} // $txt->{rpmd} // $txt->{am});
    if ($am) { $add->($am =~ /TV/ ? 'media' : $am =~ /HomePod/ ? 'speaker' : $am =~ /Mac/ ? 'computer' : 'phone', ($am =~ /^Apple/ ? $am : "Apple $am"), 70); }
    if ($txt->{md}) { $add->('media', "Google Cast: $txt->{md}", 65) if grep { $_ eq '_googlecast._tcp' } @{ $d->{services} || [] }; }

    for my $r (@SERVICE_RULES) {
        next unless $r->[1] && grep { $_ eq $r->[0] } @{ $d->{services} || [] };
        $add->($r->[1], $r->[2], 40);
    }
    for my $p (@{ $d->{ports} || [] }) { my $r = $PORT_RULES{$p} or next; $add->($r->[0], $r->[1], 15); }

    my $ss = join(' ', grep { defined } $d->{ssdp_model}, $d->{ssdp_mfr}, $d->{ssdp_server}, @{ $d->{ssdp_st} || [] });
    if ($ss) {
        $add->('media',     'Smart TV' . ($d->{ssdp_model} ? " ($d->{ssdp_model})" : ''), 45) if $ss =~ /MediaRenderer|dial-multiscreen|Samsung.*TV|webOS|Bravia|Panasonic|Roku/i;
        $add->('network',   'Router' . ($d->{ssdp_model} ? " ($d->{ssdp_model})" : ''), 45)   if $ss =~ /InternetGatewayDevice|WANIPConnection/i;
        $add->('speaker',   'Sonos ' . ($d->{ssdp_model} // ''), 50)                           if $ss =~ /Sonos/i;
        $add->('smarthome', 'Philips Hue Bridge', 50)                                          if $ss =~ /IpBridge|hue/i;
        $add->('nas',       'NAS / media server', 35)                                          if $ss =~ /MediaServer/i;
        $add->('printer',   'printer', 35)                                                     if $ss =~ /Printer/i;
    }

    my $names = join(' ', grep { defined && length } $d->{dns}, $d->{mdns_host}, $d->{nbname}, @{ $d->{mdns_names} || [] }, $d->{ssdp_name}, $d->{http_title}, $d->{http_realm});
    for my $r (@NAME_RULES) { $add->($r->[1], $r->[2], 35) if $names =~ $r->[0]; }

    if ($d->{vendor}) {
        for my $r (@VENDOR_RULES) { if ($d->{vendor} =~ $r->[0]) { $add->($r->[1], $r->[2], 25, 1); last; } }
    }
    if ($d->{random_mac} && !$d->{vendor}) {
        $add->('phone', 'phone / tablet / notebook with a private (randomised) WiFi address', 10);
    }
    my ($best) = sort { $score{$b} <=> $score{$a} } grep { !/^_/ } keys %score;
    return ('unknown', $d->{vendor} ? "$d->{vendor} device" : 'unidentified device', '') unless $best;
    # Within the winning category a brand-specific vendor text beats generic
    # service/port texts; explicit identifications (weight >= 60) beat the vendor.
    if ($vdesc{$best} && (!$desc{$best} || ($desc{"_w$best"} // 0) < 60) && $vdesc{$best} !~ /adapter|module|device$/) { $desc{$best} = $vdesc{$best}; }
    $desc{$best} //= $vdesc{$best};
    my $model = $d->{ssdp_model} // $txt->{md} // $txt->{usb_mdl} // $txt->{ty} // '';
    $model = '' if $desc{$best} =~ /\Q$model\E/;
    return ($best, $desc{$best}, $model);
}

# Best human name of a device.
sub best_name {
    my ($d) = @_;
    my $fn = $d->{mdns_txt}{fn};
    for my $n ($fn, $d->{ssdp_name}, (grep { $_ !~ /^[0-9a-f]{8,}|@/i } @{ $d->{mdns_names} || [] }), $d->{nbname}) {
        return $n if defined $n && length $n;
    }
    for my $n ($d->{mdns_host}, $d->{dns}) {
        next unless defined $n && length $n;
        (my $s = $n) =~ s/\.(local|lan|home|fritz\.box|localdomain|domain|home\.arpa)\.?$//i;
        return $s;
    }
    return '';
}

# --------------------------------------------------------------------------
# Full scan
# --------------------------------------------------------------------------

sub set_status {
    my ($txt) = @_;
    if (open(my $fh, '>', $Watch2Lox::NET_STATUS)) { print $fh time() . "\t$txt"; close $fh; }
    $LOG->("scan: $txt");
}

sub scan_running {
    open(my $lk, '>>', $Watch2Lox::NET_LOCK) or return 0;
    my $free = flock($lk, LOCK_EX | LOCK_NB);
    flock($lk, LOCK_UN) if $free;
    close $lk;
    return $free ? 0 : 1;
}

# Runs a full scan and merges it into net.json. Returns ($ok, $summary_hash | $error).
sub run_scan {
    my ($c) = @_;
    open(my $lk, '>>', $Watch2Lox::NET_LOCK) or return (0, 'cannot open lock');
    return (0, 'a scan is already running') unless flock($lk, LOCK_EX | LOCK_NB);
    my $t0 = time();
    my $if = iface_info();
    my $cidr = scan_cidr($c, $if);
    my @hosts = grep { $_ ne ($if->{ip} // '') } cidr_hosts($cidr);
    unless (@hosts) { set_status('idle'); close $lk; return (0, 'cannot determine the network - set the subnet in Settings'); }
    my $deep = $c->{global}{net_deep} ? 1 : 0;

    set_status("sweeping $cidr");
    udp_sweep(\@hosts);
    my $pinged = ping_sweep(\@hosts);
    udp_sweep(\@hosts);
    sleep 2;
    my $nb = neighbours($if->{if});
    my %online;
    for my $ip (keys %$nb) {
        next unless $nb->{$ip}{mac} && $nb->{$ip}{mac} ne '00:00:00:00:00:00';
        next unless $nb->{$ip}{state} =~ /REACHABLE|DELAY|PROBE|PERMANENT/ || $pinged->{$ip};
        next unless grep { $_ eq $ip } @hosts;
        $online{$ip} = $nb->{$ip}{mac};
    }
    $online{ $if->{ip} } = $if->{mac} if $if->{ip} && $if->{mac};
    my @live = ip_sort(keys %online);

    my ($md, $sd, $nn) = ({}, {}, {});
    if ($deep) {
        set_status('mDNS / Bonjour');
        $md = mdns_discover(\@live);
        set_status('SSDP / UPnP');
        $sd = ssdp_discover();
        set_status('NetBIOS');
        $nn = nbns_discover(\@live);
    }
    set_status('host names and ports (' . scalar(@live) . ' devices)');
    my $hd = host_details(\@live, $deep);
    my $vend = oui_lookup(values %online);
    my $known = known_ips();
    my $ctx = { self_ip => $if->{ip}, gw => $if->{gw}, known => $known };

    my $now = int(time());
    my $net = Watch2Lox::load_json($Watch2Lox::NET_FILE, {});
    $net->{devices} ||= {};
    my %new;
    for my $ip (@live) {
        my $mac = $online{$ip};
        my $e = $net->{devices}{$mac};
        unless ($e) { $e = $net->{devices}{$mac} = { mac => $mac, first_seen => $now }; $new{$mac} = 1; }
        my $m = $md->{$ip} || {}; my $s = $sd->{$ip} || {}; my $h = $hd->{$ip} || {};
        (my $p6 = $mac) =~ s/://g;
        my %d = (
            mac => $mac, ip => $ip, vendor => $vend->{ substr($p6, 0, 6) } // '',
            random_mac => is_random_mac($mac), dns => $h->{dns}, nbname => $nn->{$ip},
            mdns_host => $m->{hostname}, mdns_names => $m->{names} || [], services => $m->{services} || [], mdns_txt => $m->{txt} || {},
            ssdp_name => $s->{friendlyName}, ssdp_mfr => $s->{manufacturer}, ssdp_model => $s->{modelName}, ssdp_server => $s->{server}, ssdp_st => $s->{st} || [],
            ports => $h->{ports} || [], http_title => $h->{http_title}, http_server => $h->{http_server}, http_realm => $h->{http_realm},
            plugins => ($known->{$ip}{plugins} || []),
        );
        unless ($deep) {   # keep details of the last deep scan
            for my $k (qw(mdns_host mdns_names services mdns_txt ssdp_name ssdp_mfr ssdp_model ssdp_server ssdp_st ports http_title http_server http_realm nbname)) {
                $d{$k} = $e->{$k} if !$d{$k} || (ref $d{$k} eq 'ARRAY' && !@{ $d{$k} }) || (ref $d{$k} eq 'HASH' && !%{ $d{$k} });
            }
        }
        my ($cat, $desc, $model) = classify(\%d, $ctx);
        %$e = (%$e, %d, category => $cat, desc => $desc, model => $model, name => best_name(\%d),
               last_seen => $now, online => 1, misses => 0);
        delete $e->{$_} for grep { !defined $e->{$_} } keys %$e;
    }
    my $miss = $c->{global}{net_miss_scans} || 2;
    my $prune = 86400 * ($c->{global}{net_prune_days} || 90);
    for my $mac (keys %{ $net->{devices} }) {
        my $e = $net->{devices}{$mac};
        next if $e->{last_seen} == $now;
        $e->{misses} = ($e->{misses} // 0) + 1;
        $e->{online} = 0 if $e->{misses} >= $miss;
        if ($now - ($e->{last_seen} // 0) > $prune && !$c->{devices}{$mac}) { delete $net->{devices}{$mac}; }
    }
    $net->{last_scan} = $now;
    $net->{last_deep} = $now if $deep;
    $net->{duration}  = sprintf('%.0f', time() - $t0);
    $net->{cidr}      = $cidr;
    $net->{iface}     = $if;
    $net->{new_last}  = [ sort keys %new ];
    Watch2Lox::save_json_atomic($Watch2Lox::NET_FILE, $net);
    set_status('idle');
    flock($lk, LOCK_UN); close $lk;
    return (1, { cidr => $cidr, online => scalar(@live), new => [ sort keys %new ], duration => $net->{duration} });
}

1;
