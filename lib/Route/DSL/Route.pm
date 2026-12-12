package Route::DSL::Route;

use strict;
use warnings;
use Exporter 'import';
use JSON::PP ();
use Scalar::Util qw(blessed);

our @EXPORT_OK = qw(
    connect_through select_least_ping connect_if connect_default
    merge_ordered merge_unordered
    domains ips geosite geoip conditions
    is_route is_least_ping_pool concrete_outbound_hops
    route_kind route_alternatives route_children
    least_ping_pool_candidates least_ping_pool_fallback
    normalize_condition combine_conditions condition_is_catch_all condition_to_rule_fields
    deep_copy
);

my $JSON = JSON::PP->new->canonical(1)->allow_nonref(1);

my %CONDITION_FIELD_ALIASES = (
    domains     => 'domain',
    domain      => 'domain',
    ips         => 'ip',
    ip          => 'ip',
    port        => 'port',
    sourcePort  => 'sourcePort',
    localPort   => 'localPort',
    network     => 'network',
    inboundTags => 'inboundTag',
    inboundTag  => 'inboundTag',
    sourceIPs   => 'sourceIP',
    sourceIP    => 'sourceIP',
    localIPs    => 'localIP',
    localIP     => 'localIP',
    users       => 'user',
    user        => 'user',
    protocols   => 'protocol',
    protocol    => 'protocol',
    vlessRoute  => 'vlessRoute',
    attrs       => 'attrs',
    process     => 'process',
    localOS     => 'localOS',
);

my %LIST_CONDITION_FIELDS = map { $_ => 1 } qw(
    domain ip inboundTag sourceIP localIP user protocol process localOS
);

my %DOMAIN_MATCHER_PREFIXES = map { $_ => 1 } qw(
    domain full keyword regexp dotless geosite ext
);

sub deep_copy {
    my ($value) = @_;
    return undef unless defined $value;
    my $reference = ref $value;
    return { map { $_ => deep_copy($value->{$_}) } keys %$value } if $reference eq 'HASH';
    return [ map { deep_copy($_) } @$value ] if $reference eq 'ARRAY';
    return $value;
}

sub geosite {
    die "Route::DSL: geosite expects exactly one category name\n" unless @_ == 1;
    my ($category) = @_;
    die "Route::DSL: geosite category must be a non-empty scalar value\n"
        unless defined($category) && !ref($category) && length($category);
    die "Route::DSL: geosite category must not contain whitespace\n"
        if $category =~ /\s/;
    die "Route::DSL: geosite category '$category' should not include the geosite: prefix\n"
        if $category =~ /^geosite:/;
    return "geosite:$category";
}

sub geoip {
    die "Route::DSL: geoip expects exactly one category name\n" unless @_ == 1;
    my ($category) = @_;
    die "Route::DSL: geoip category must be a non-empty scalar value\n"
        unless defined($category) && !ref($category) && length($category);
    die "Route::DSL: geoip category must not contain whitespace\n"
        if $category =~ /\s/;
    die "Route::DSL: geoip category '$category' should not include the geoip: prefix\n"
        if $category =~ /^geoip:/;
    return "geoip:$category";
}

sub domains {
    die "Route::DSL: domains requires at least one domain entry\n" unless @_;
    my @normalized;
    for my $entry (@_) {
        die "Route::DSL: domains entries must be non-empty scalar values\n"
            unless defined($entry) && !ref($entry) && length($entry);
        if ($entry =~ /^([A-Za-z]+):/) {
            my $prefix = $1;
            die "Route::DSL: domains entry '$entry' uses unknown matcher prefix '$prefix:'\n"
                unless $DOMAIN_MATCHER_PREFIXES{$prefix};
            push @normalized, $entry;
        } else {
            push @normalized, "domain:$entry";
        }
    }
    return { domains => \@normalized };
}

sub ips {
    die "Route::DSL: ips requires at least one IP entry\n" unless @_;
    my @normalized;
    for my $entry (@_) {
        die "Route::DSL: ips entries must be non-empty scalar values\n"
            unless defined($entry) && !ref($entry) && length($entry);
        push @normalized, $entry;
    }
    return { ips => \@normalized };
}

sub conditions {
    die "Route::DSL: conditions requires at least one condition fragment\n" unless @_;
    my %merged;
    for my $fragment (@_) {
        die "Route::DSL: conditions expects condition hash references from domains, ips, or plain condition hashes\n"
            unless ref($fragment) eq 'HASH';
        for my $key (sort keys %$fragment) {
            die "Route::DSL: conditions received condition field '$key' more than once\n"
                if exists $merged{$key};
            $merged{$key} = deep_copy($fragment->{$key});
        }
    }
    return \%merged;
}

sub _json_equal {
    my ($left, $right) = @_;
    return $JSON->encode($left) eq $JSON->encode($right);
}

sub _validate_raw_outbound {
    my ($raw, $context) = @_;
    die "Route::DSL: $context expects an outbound hash reference\n"
        unless ref($raw) eq 'HASH';

    my $protocol = $raw->{protocol};
    die "Route::DSL: $context outbound requires a non-empty protocol string\n"
        unless defined($protocol) && !ref($protocol) && length($protocol);

    die "Route::DSL: $context outbound must not contain proxySettings; use connect_through instead\n"
        if exists($raw->{proxySettings}) && defined($raw->{proxySettings});

    if (defined $raw->{streamSettings}) {
        die "Route::DSL: $context outbound streamSettings must be a hash reference\n"
            unless ref($raw->{streamSettings}) eq 'HASH';
        if (defined $raw->{streamSettings}{sockopt}) {
            my $sockopt = $raw->{streamSettings}{sockopt};
            die "Route::DSL: $context outbound streamSettings.sockopt must be a hash reference\n"
                unless ref($sockopt) eq 'HASH';
            my $dialer_proxy = $sockopt->{dialerProxy};
            die "Route::DSL: $context outbound already defines streamSettings.sockopt.dialerProxy; build the chain with connect_through instead\n"
                if defined($dialer_proxy) && (ref($dialer_proxy) || $dialer_proxy ne '');
        }
    }
}

sub _concrete_outbound_hops {
    my ($value, $context) = @_;
    die "Route::DSL: $context is required\n" unless defined $value;

    if (is_least_ping_pool($value)) {
        die "Route::DSL: $context cannot be a select_least_ping pool; dialerProxy and fallbackTag require a concrete outbound\n";
    }
    if (is_route($value)) {
        die "Route::DSL: $context cannot be a route; route expressions belong under connect_if or compile\n";
    }
    if (blessed($value) && $value->isa('Route::DSL::Chain')) {
        my @hops = @{$value->{hops}};
        for my $index (0 .. $#hops) {
            my $hop_context = $context . ' chain hop ' . ($index + 1);
            _validate_raw_outbound($hops[$index], $hop_context);
        }
        return \@hops;
    }
    if (ref($value) eq 'HASH') {
        _validate_raw_outbound($value, $context);
        return [ $value ];
    }
    die "Route::DSL: $context must be an outbound hash reference or a connect_through chain\n";
}

sub concrete_outbound_hops {
    my ($value, $context) = @_;
    $context //= 'outbound expression';
    return _concrete_outbound_hops($value, $context);
}

sub is_route {
    my ($value) = @_;
    return defined($value) && blessed($value) && $value->isa('Route::DSL::RouteNode');
}

sub is_least_ping_pool {
    my ($value) = @_;
    return defined($value) && blessed($value) && $value->isa('Route::DSL::LeastPingPool');
}

sub connect_through {
    die "Route::DSL: connect_through requires exactly two arguments: relay and target\n"
        unless @_ == 2;
    my ($relay, $target) = @_;
    my $relay_hops = _concrete_outbound_hops($relay, 'connect_through relay');
    my $target_hops = _concrete_outbound_hops($target, 'connect_through target');
    return bless { hops => [ @$relay_hops, @$target_hops ] }, 'Route::DSL::Chain';
}

sub select_least_ping {
    die "Route::DSL: select_least_ping requires at least one candidate and a fallback\n"
        unless @_;

    my @arguments = @_;
    my %options;
    while (@arguments >= 2
        && defined($arguments[-2])
        && !ref($arguments[-2])
        && $arguments[-2] eq 'fallback') {
        my $value = pop @arguments;
        my $key = pop @arguments;
        die "Route::DSL: select_least_ping option 'fallback' specified more than once\n"
            if exists $options{$key};
        $options{$key} = $value;
    }

    die "Route::DSL: select_least_ping requires fallback => outbound expression\n"
        unless exists($options{fallback}) && defined($options{fallback});

    my @candidates;
    if (@arguments == 1 && ref($arguments[0]) eq 'ARRAY') {
        @candidates = @{$arguments[0]};
    } else {
        @candidates = @arguments;
    }
    die "Route::DSL: select_least_ping requires at least one candidate\n"
        unless @candidates;

    for my $candidate (@candidates) {
        next if is_least_ping_pool($candidate);
        _concrete_outbound_hops($candidate, 'select_least_ping candidate');
    }
    _concrete_outbound_hops($options{fallback}, 'select_least_ping fallback');

    return bless {
        candidates => [ @candidates ],
        fallback   => $options{fallback},
    }, 'Route::DSL::LeastPingPool';
}

sub _validate_route_target {
    my ($target) = @_;
    die "Route::DSL: route target is required\n" unless defined $target;
    return if is_route($target) || is_least_ping_pool($target);
    _concrete_outbound_hops($target, 'route target');
}

sub connect_if {
    die "Route::DSL: connect_if requires exactly two arguments: rules and target\n"
        unless @_ == 2;
    my ($rules, $target) = @_;
    _validate_route_target($target);

    my @condition_hashes;
    if (ref($rules) eq 'HASH') {
        @condition_hashes = ($rules);
    } elsif (ref($rules) eq 'ARRAY') {
        die "Route::DSL: connect_if rules array must not be empty\n"
            unless @$rules;
        for my $condition (@$rules) {
            die "Route::DSL: connect_if rules array must contain condition hash references\n"
                unless ref($condition) eq 'HASH';
        }
        @condition_hashes = @$rules;
    } else {
        die "Route::DSL: connect_if expects a condition hash reference or an array of condition hash references\n";
    }

    my @alternatives;
    for my $condition (@condition_hashes) {
        push @alternatives, {
            condition => normalize_condition($condition, 'connect_if condition'),
            target    => $target,
        };
    }
    return bless {
        kind         => 'branches',
        alternatives => \@alternatives,
    }, 'Route::DSL::RouteNode';
}

sub connect_default {
    die "Route::DSL: connect_default requires exactly one argument: target\n"
        unless @_ == 1;
    my ($target) = @_;
    _validate_route_target($target);
    return bless {
        kind         => 'branches',
        alternatives => [
            { condition => {}, target => $target },
        ],
    }, 'Route::DSL::RouteNode';
}

sub _validate_merge_routes {
    my ($name, @routes) = @_;
    die "Route::DSL: $name requires at least one route\n" unless @routes;
    for my $route (@routes) {
        die "Route::DSL: $name expects route values created by connect_if, connect_default, merge_ordered, or merge_unordered\n"
            unless is_route($route);
    }
    return \@routes;
}

sub merge_ordered {
    my @routes = @_;
    return bless {
        kind     => 'ordered_merge',
        children => _validate_merge_routes('merge_ordered', @routes),
    }, 'Route::DSL::RouteNode';
}

sub merge_unordered {
    my @routes = @_;
    return bless {
        kind     => 'unordered_merge',
        children => _validate_merge_routes('merge_unordered', @routes),
    }, 'Route::DSL::RouteNode';
}

sub route_kind {
    my ($route) = @_;
    die "Route::DSL: route_kind expects a route\n" unless is_route($route);
    return $route->{kind};
}

sub route_alternatives {
    my ($route) = @_;
    die "Route::DSL: route_alternatives expects a route\n" unless is_route($route);
    die "Route::DSL: route_alternatives expects a connect_if or connect_default route\n"
        unless $route->{kind} eq 'branches';
    return $route->{alternatives};
}

sub route_children {
    my ($route) = @_;
    die "Route::DSL: route_children expects a route\n" unless is_route($route);
    die "Route::DSL: route_children expects a merge_ordered or merge_unordered route\n"
        unless $route->{kind} eq 'ordered_merge' || $route->{kind} eq 'unordered_merge';
    return $route->{children};
}

sub least_ping_pool_candidates {
    my ($pool) = @_;
    die "Route::DSL: least_ping_pool_candidates expects a select_least_ping pool\n"
        unless is_least_ping_pool($pool);
    return $pool->{candidates};
}

sub least_ping_pool_fallback {
    my ($pool) = @_;
    die "Route::DSL: least_ping_pool_fallback expects a select_least_ping pool\n"
        unless is_least_ping_pool($pool);
    return $pool->{fallback};
}

sub normalize_condition {
    my ($condition, $context) = @_;
    $context //= 'rule condition';
    die "Route::DSL: $context must be a hash reference\n"
        unless ref($condition) eq 'HASH';

    my %normalized;
    for my $key (sort keys %$condition) {
        die "Route::DSL: $context has unknown condition key '$key'\n"
            unless exists $CONDITION_FIELD_ALIASES{$key};
        my $field = $CONDITION_FIELD_ALIASES{$key};
        die "Route::DSL: $context specifies field '$field' more than once through different key names\n"
            if exists $normalized{$field};
        my $value = $condition->{$key};

        if ($LIST_CONDITION_FIELDS{$field}) {
            die "Route::DSL: $context condition '$key' expects a non-empty array reference\n"
                unless ref($value) eq 'ARRAY' && @$value;
            my @items;
            for my $item (@$value) {
                die "Route::DSL: $context condition '$key' items must be defined scalar values\n"
                    if !defined($item) || ref($item);
                push @items, $item;
            }
            $normalized{$field} = \@items;
        } elsif ($field eq 'network') {
            die "Route::DSL: $context condition '$key' expects 'tcp', 'udp', or 'tcp,udp'\n"
                unless defined($value) && !ref($value);
            my %seen;
            for my $token (split /,/, "$value") {
                die "Route::DSL: $context condition '$key' contains invalid network '$token'\n"
                    unless $token eq 'tcp' || $token eq 'udp';
                $seen{$token} = 1;
            }
            die "Route::DSL: $context condition '$key' must not be empty\n" unless %seen;
            if (!($seen{tcp} && $seen{udp})) {
                $normalized{network} = $seen{tcp} ? 'tcp' : 'udp';
            }
        } elsif ($field eq 'port' || $field eq 'sourcePort' || $field eq 'localPort' || $field eq 'vlessRoute') {
            die "Route::DSL: $context condition '$key' expects a defined number or string\n"
                unless defined($value) && !ref($value);
            $normalized{$field} = $value;
        } elsif ($field eq 'attrs') {
            die "Route::DSL: $context condition '$key' expects a hash reference\n"
                unless ref($value) eq 'HASH';
            my %attrs;
            for my $header (sort keys %$value) {
                die "Route::DSL: $context condition '$key' values must be defined scalar values\n"
                    if !defined($value->{$header}) || ref($value->{$header});
                $attrs{$header} = $value->{$header};
            }
            $normalized{$field} = \%attrs;
        } else {
            die "Route::DSL: $context has unsupported condition field '$field'\n";
        }
    }
    return \%normalized;
}

sub combine_conditions {
    my ($left, $right) = @_;
    $left  //= {};
    $right //= {};
    my %result = %{ deep_copy($left) };

    for my $key (sort keys %$right) {
        my $right_value = $right->{$key};
        if (!exists $result{$key}) {
            $result{$key} = deep_copy($right_value);
            next;
        }
        my $left_value = $result{$key};
        next if _json_equal($left_value, $right_value);

        if ($key eq 'network') {
            my %left_tokens = map { $_ => 1 } split /,/, $left_value;
            my %right_tokens = map { $_ => 1 } split /,/, $right_value;
            my @overlap = grep { $left_tokens{$_} && $right_tokens{$_} } qw(tcp udp);
            die "Route::DSL: cannot combine conditions: network values '$left_value' and '$right_value' have no overlap\n"
                unless @overlap;
            if (@overlap == 2) {
                delete $result{$key};
            } else {
                $result{$key} = $overlap[0];
            }
        } elsif ($key eq 'inboundTag' || $key eq 'protocol') {
            my %wanted = map { $_ => 1 } @$right_value;
            my %added;
            my @overlap;
            for my $item (@$left_value) {
                push @overlap, $item if $wanted{$item} && !$added{$item}++;
            }
            die "Route::DSL: cannot combine conditions: field '$key' values have no overlap\n"
                unless @overlap;
            $result{$key} = \@overlap;
        } else {
            die "Route::DSL: cannot combine conditions: both branches constrain field '$key' differently\n";
        }
    }
    return \%result;
}

sub condition_is_catch_all {
    my ($condition) = @_;
    return !keys %$condition;
}

sub condition_to_rule_fields {
    my ($condition) = @_;
    my $copy = deep_copy($condition);
    if (!keys %$copy) {
        return { network => 'tcp,udp' };
    }
    return $copy;
}

package Route::DSL::Chain;
package Route::DSL::LeastPingPool;
package Route::DSL::RouteNode;

1;
