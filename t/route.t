use strict;
use warnings;
use Test::More;
use JSON::PP ();
use lib 'lib';
use Route::DSL qw(
    connect_through select_least_ping connect_if connect_default
    merge_ordered merge_unordered compile
    conditions domains ips geosite geoip
);

my $JSON = JSON::PP->new->canonical(1);

sub outbound_by_tag {
    my ($config, $tag) = @_;
    my ($outbound) = grep { $_->{tag} eq $tag } @{$config->{outbounds}};
    return $outbound;
}

sub outbounds_with_tag_prefix {
    my ($config, $prefix) = @_;
    return grep { index($_->{tag}, $prefix) == 0 } @{$config->{outbounds}};
}

sub make_outbounds {
    return (
        {
            tag      => 'final',
            protocol => 'socks',
            settings => { address => '127.0.0.1', port => 2000 },
        },
        {
            tag      => 'relay_1',
            protocol => 'socks',
            settings => { address => '127.0.0.1', port => 1001 },
        },
        {
            tag      => 'relay_2',
            protocol => 'socks',
            settings => { address => '127.0.0.1', port => 1002 },
        },
        {
            tag      => 'direct',
            protocol => 'freedom',
            settings => {},
        },
        {
            tag      => 'block',
            protocol => 'blackhole',
            settings => {},
        },
    );
}

subtest 'basic lowering with chain, pool, fallback and default' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $final_before = $JSON->encode($final);
    my $direct_before = $JSON->encode($direct);

    my $out_through_relay_1 = connect_through $relay_1, $final;
    my $out_through_relay_2 = connect_through $relay_2, $final;
    my $merged = select_least_ping
        $out_through_relay_1,
        $out_through_relay_2,
        $final,
        fallback => $direct;
    my $rules_1 = { domains => ['domain:example.com'] };
    my $rules_2 = { domains => ['geosite:cn'] };
    my $rules_1_before = $JSON->encode($rules_1);
    my $route_1 = connect_if $rules_1, $direct;
    my $route_2 = connect_if $rules_2, $merged;
    my $all_route = merge_ordered $route_1, $route_2, connect_default $block;

    my $config = compile $all_route;

    is $config->{routing}{domainStrategy}, 'IPOnDemand', 'default domainStrategy';
    is scalar @{$config->{routing}{rules}}, 3, 'three rules emitted';
    is scalar @{$config->{routing}{balancers}}, 1, 'one balancer emitted';

    my $balancer = $config->{routing}{balancers}[0];
    is $balancer->{strategy}{type}, 'leastPing', 'balancer strategy is leastPing';
    is scalar @{$balancer->{selector}}, 1, 'balancer has one selector prefix';
    my $selector_prefix = $balancer->{selector}[0];

    my $rules = $config->{routing}{rules};
    ok defined(outbound_by_tag($config, $rules->[0]{outboundTag})), 'first rule targets an existing outbound';
    is $rules->[0]{balancerTag}, undef, 'first rule has no balancerTag';
    is outbound_by_tag($config, $rules->[0]{outboundTag})->{protocol}, 'freedom', 'first rule goes direct';
    is $rules->[1]{balancerTag}, $balancer->{tag}, 'second rule targets balancer';
    is $rules->[1]{outboundTag}, undef, 'second rule has no outboundTag';
    ok defined(outbound_by_tag($config, $rules->[2]{outboundTag})), 'default rule targets an existing outbound';
    is outbound_by_tag($config, $rules->[2]{outboundTag})->{protocol}, 'blackhole', 'default rule is catch-all block';

    is $config->{outbounds}[0]{tag}, $rules->[2]{outboundTag}, 'default outbound is placed first';
    is $rules->[2]{network}, 'tcp,udp', 'catch-all rule matches tcp and udp';
    is $rules->[0]{domain}[0], 'domain:example.com', 'domain rule uses target field name';
    is $rules->[1]{domain}[0], 'geosite:cn', 'second domain rule uses target field name';

    my @candidate_outbounds = outbounds_with_tag_prefix($config, $selector_prefix);
    is scalar @candidate_outbounds, 3, 'three candidate outbounds share selector prefix';
    for my $candidate (@candidate_outbounds) {
        is outbound_by_tag($config, $candidate->{tag})->{tag}, $candidate->{tag}, 'candidate tag is an outbound tag';
    }
    my @hop_outbounds = grep { index($_->{tag}, 'rdsl_hop__') == 0 } @{$config->{outbounds}};
    is scalar @hop_outbounds, 2, 'two relay hop outbounds created';
    for my $hop (@hop_outbounds) {
        ok index($hop->{tag}, $selector_prefix) != 0, 'hop tag is outside balancer selector prefix';
        ok !defined($hop->{streamSettings}{sockopt}{dialerProxy}), 'first hop has no dialerProxy';
    }

    my @via_candidates = grep {
        defined($_->{streamSettings}{sockopt}{dialerProxy})
    } @candidate_outbounds;
    is scalar @via_candidates, 2, 'two candidates are chained through a relay';
    for my $candidate (@via_candidates) {
        my $dialer_tag = $candidate->{streamSettings}{sockopt}{dialerProxy};
        my $hop = outbound_by_tag($config, $dialer_tag);
        ok defined($hop), 'dialerProxy points to an existing outbound';
        ok index($dialer_tag, 'rdsl_hop__') == 0, 'dialerProxy points to relay hop';
        is $candidate->{settings}{port}, 2000, 'chained candidate keeps final server settings';
    }
    my ($unwrapped_candidate) = grep {
        !defined($_->{streamSettings}{sockopt}{dialerProxy})
    } @candidate_outbounds;
    ok defined($unwrapped_candidate), 'one candidate is the bare final outbound';
    is $unwrapped_candidate->{settings}{port}, 2000, 'bare candidate keeps final settings';

    my $fallback = outbound_by_tag($config, $balancer->{fallbackTag});
    is $fallback->{protocol}, 'freedom', 'fallbackTag points to explicit fallback outbound';
    is $fallback->{tag}, $rules->[0]{outboundTag}, 'fallback reuses direct route target tag';
    is scalar(grep { $_->{tag} eq $fallback->{tag} } @{$config->{outbounds}}), 1,
        'same direct outbound is not duplicated';

    is_deeply $config->{observatory}{subjectSelector}, [ $selector_prefix ],
        'observatory probes balancer candidate prefix';
    is $config->{observatory}{probeURL}, 'https://www.google.com/generate_204',
        'default observatory probeURL uses source JSON field name';
    is $config->{observatory}{probeInterval}, '10s', 'default observatory interval';
    ok $config->{observatory}{enableConcurrency}, 'default observatory concurrency is true';

    is $JSON->encode($final), $final_before, 'raw final outbound input is not mutated';
    is $JSON->encode($direct), $direct_before, 'raw direct outbound input is not mutated';
    is $JSON->encode($rules_1), $rules_1_before, 'rule condition input hash is not mutated';
};

subtest 'compile options and base config' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $pool = select_least_ping $final, fallback => $direct;
    my $route = merge_ordered(
        connect_if({ domains => ['domain:example.com'] }, $pool),
        connect_default($block),
    );

    my $base = {
        log      => { loglevel => 'warning' },
        dns      => { servers => ['localhost'] },
        inbounds => [
            { tag => 'socks', protocol => 'socks', port => 10808, listen => '127.0.0.1' },
        ],
    };
    my $base_before = $JSON->encode($base);
    my $config = compile(
        $route,
        base => $base,
        domainStrategy => 'AsIs',
        observatory => {
            probeURL => 'http://127.0.0.1:8080/generate_204',
            probeInterval => '30s',
            enableConcurrency => 0,
        },
    );
    is_deeply $config->{log}, { loglevel => 'warning' }, 'base log preserved';
    is_deeply $config->{dns}, { servers => ['localhost'] }, 'base dns preserved';
    is scalar @{$config->{inbounds}}, 1, 'base inbounds preserved';
    is $config->{routing}{domainStrategy}, 'AsIs', 'domainStrategy override works';
    is $config->{observatory}{probeURL}, 'http://127.0.0.1:8080/generate_204', 'probeURL override works';
    is $config->{observatory}{probeInterval}, '30s', 'probeInterval override works';
    ok !$config->{observatory}{enableConcurrency}, 'enableConcurrency override works';
    is $JSON->encode($base), $base_before, 'base config input is not mutated';

    my $route_without_pool = merge_ordered(
        connect_if({ domains => ['domain:example.com'] }, $direct),
        connect_default($block),
    );
    my $plain = compile $route_without_pool;
    ok !exists $plain->{observatory}, 'observatory omitted when no leastPing pool exists';
    ok !exists $plain->{routing}{balancers}, 'balancers omitted when no leastPing pool exists';

    eval { compile $route_without_pool, base => { outbounds => [] } };
    like $@, qr/must not contain 'outbounds'/, 'base config cannot contain outbounds';
    eval { compile $route_without_pool, unknownOption => 1 };
    like $@, qr/unknown compile option/, 'unknown compile option is rejected';
    eval { compile $route_without_pool, domainStrategy => 'Nope' };
    like $@, qr/domainStrategy/, 'invalid domainStrategy is rejected';
    eval { compile $route_without_pool, observatory => { bogus => 1 } };
    like $@, qr/unknown observatory option/, 'unknown observatory option is rejected';
    eval { compile $direct };
    like $@, qr/compile expects a route/, 'compile requires a route';
};

subtest 'nested route flattening and fallthrough' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $inner = connect_if { domains => ['domain:inner.example'] }, $final;
    my $route = merge_ordered(
        connect_if({ inboundTags => ['socks'] }, $inner),
        connect_if({ domains => ['domain:after.example'] }, $direct),
        connect_default($block),
    );
    my $config = compile $route;
    my $rules = $config->{routing}{rules};
    is scalar @$rules, 3, 'nested partial route flattens with fallthrough';
    is_deeply $rules->[0]{inboundTag}, ['socks'], 'outer condition kept';
    is_deeply $rules->[0]{domain}, ['domain:inner.example'], 'inner condition combined with outer condition';
    is_deeply $rules->[1]{domain}, ['domain:after.example'], 'outer next branch follows nested route';
    is_deeply $rules->[2]{network}, 'tcp,udp', 'default branch remains last';

    my $inner_with_default = merge_ordered(
        connect_if({ domains => ['domain:nested.example'] }, $final),
        connect_default($block),
    );
    my $outer_with_default = merge_ordered(
        connect_if({ inboundTags => ['socks'] }, $inner_with_default),
        connect_if({ inboundTags => ['http'] }, $direct),
        connect_default($block),
    );
    my $config2 = compile $outer_with_default;
    my $rules2 = $config2->{routing}{rules};
    is scalar @$rules2, 4, 'nested route with default expands all branches';
    is_deeply $rules2->[0]{inboundTag}, ['socks'], 'nested first branch outer condition';
    is_deeply $rules2->[0]{domain}, ['domain:nested.example'], 'nested first branch inner condition';
    is_deeply $rules2->[1]{inboundTag}, ['socks'], 'nested default carries outer condition only';
    is_deeply $rules2->[1]{domain}, undef, 'nested default has no inner domain condition';
    is_deeply $rules2->[2]{inboundTag}, ['http'], 'outer second branch still emitted';
    is_deeply $rules2->[3]{network}, 'tcp,udp', 'outer default remains last';
};

subtest 'condition combination rules' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $route = merge_ordered(
        connect_if(
            { inboundTags => ['socks', 'mixed'] },
            connect_if({ inboundTags => ['mixed', 'http'] }, $direct),
        ),
        connect_default($block),
    );
    my $config = compile $route;
    is_deeply $config->{routing}{rules}[0]{inboundTag}, ['mixed'],
        'inboundTag conditions intersect';

    my $network_route = merge_ordered(
        connect_if(
            { network => 'tcp,udp' },
            connect_if({ domains => ['domain:example.com'] }, $direct),
        ),
        connect_default($block),
    );
    my $network_config = compile $network_route;
    is_deeply $network_config->{routing}{rules}[0]{domain}, ['domain:example.com'],
        'network tcp,udp behaves as no restriction';
    ok !exists $network_config->{routing}{rules}[0]{network},
        'redundant network tcp,udp omitted when other conditions exist';

    my $domain_conflict = connect_if(
        { domains => ['domain:outer.example'] },
        connect_if({ domains => ['domain:inner.example'] }, $direct),
    );
    eval { compile merge_ordered($domain_conflict, connect_default($block)) };
    like $@, qr/cannot combine conditions.*domain/, 'conflicting domain conditions rejected';

    my $tag_conflict = connect_if(
        { inboundTags => ['socks'] },
        connect_if({ inboundTags => ['http'] }, $direct),
    );
    eval { compile merge_ordered($tag_conflict, connect_default($block)) };
    like $@, qr/field 'inboundTag'.*no overlap/, 'disjoint inboundTag intersection rejected';

    my $network_conflict = connect_if(
        { network => 'tcp' },
        connect_if({ network => 'udp' }, $direct),
    );
    eval { compile merge_ordered($network_conflict, connect_default($block)) };
    like $@, qr/network values.*no overlap/, 'contradictory network conditions rejected';
};

subtest 'adjacent rule merging is limited to safe cases' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $route = merge_ordered(
        connect_if({ domains => ['domain:a.example'] }, $direct),
        connect_if({ domains => ['domain:b.example'] }, $direct),
        connect_default($block),
    );
    my $config = compile $route;
    my $rules = $config->{routing}{rules};
    is scalar @$rules, 2, 'adjacent same-target domain rules merge';
    is_deeply $rules->[0]{domain}, ['domain:a.example', 'domain:b.example'],
        'merged domain list preserves order';

    my $multi_field_route = merge_ordered(
        connect_if({ domains => ['domain:a.example'], ips => ['1.1.1.1'] }, $direct),
        connect_if({ domains => ['domain:b.example'], ips => ['2.2.2.2'] }, $direct),
        connect_default($block),
    );
    my $multi_config = compile $multi_field_route;
    is scalar @{$multi_config->{routing}{rules}}, 3,
        'rules differing in multiple condition fields are not merged';

    my $inverse_route = merge_ordered(
        connect_if({ ips => ['!geoip:cn'] }, $direct),
        connect_if({ ips => ['geoip:us'] }, $direct),
        connect_default($block),
    );
    my $inverse_config = compile $inverse_route;
    is scalar @{$inverse_config->{routing}{rules}}, 3,
        'ip rules with inverse entries are not merged';
};

subtest 'validation errors and fallback requirement' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();

    eval { select_least_ping $final };
    like $@, qr/requires fallback/, 'select_least_ping requires explicit fallback';
    eval { select_least_ping $final, $relay_1, $relay_2 };
    like $@, qr/requires fallback/, 'missing fallback rejected even with multiple candidates';

    my $pool = select_least_ping $final, fallback => $direct;
    eval { select_least_ping $final, fallback => $pool };
    like $@, qr/cannot be a select_least_ping pool/, 'pool fallback rejected';
    eval { connect_through $pool, $final };
    like $@, qr/cannot be a select_least_ping pool/, 'pool relay rejected';

    my $proxy_settings_outbound = {
        tag => 'legacy',
        protocol => 'socks',
        proxySettings => { tag => 'relay_1' },
        settings => { address => '127.0.0.1', port => 2000 },
    };
    eval { connect_if({ domains => ['domain:a'] }, $proxy_settings_outbound) };
    like $@, qr/proxySettings/, 'proxySettings rejected';

    my $dialer_proxy_outbound = {
        tag => 'prechained',
        protocol => 'socks',
        settings => { address => '127.0.0.1', port => 2000 },
        streamSettings => { sockopt => { dialerProxy => 'relay' } },
    };
    eval { connect_if({ domains => ['domain:a'] }, $dialer_proxy_outbound) };
    like $@, qr/already defines streamSettings\.sockopt\.dialerProxy/,
        'existing dialerProxy rejected';

    eval { connect_if({ bogus => ['x'] }, $direct) };
    like $@, qr/unknown condition key/, 'unknown condition key rejected';
    eval { connect_if({ domain => ['a'], domains => ['b'] }, $direct) };
    like $@, qr/more than once through different key names/, 'duplicate alias rejected';
    eval { connect_if({ network => 'icmp' }, $direct) };
    like $@, qr/invalid network/, 'invalid network rejected';
    eval { connect_if({ domains => [] }, $direct) };
    like $@, qr/expects a non-empty array reference/, 'empty condition list rejected';
};

subtest 'multiple pools and pool caching' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $via = connect_through $relay_1, $final;
    my $pool_1 = select_least_ping $final, fallback => $direct;
    my $pool_2 = select_least_ping $via, fallback => $block;
    my $route = merge_ordered(
        connect_if({ domains => ['domain:a.example'] }, $pool_1),
        connect_if({ domains => ['domain:b.example'] }, $pool_2),
        connect_default($direct),
    );
    my $config = compile $route;
    my $balancers = $config->{routing}{balancers};
    is scalar @$balancers, 2, 'two pools generate two balancers';
    is scalar @{$config->{observatory}{subjectSelector}}, 2,
        'observatory covers both pool prefixes';
    my %fallback_protocols = map {
        $_->{fallbackTag} => outbound_by_tag($config, $_->{fallbackTag})->{protocol}
    } @$balancers;
    is_deeply [ sort values %fallback_protocols ], [ 'blackhole', 'freedom' ],
        'each balancer keeps its own explicit fallback';
    my $rules = $config->{routing}{rules};
    isnt $rules->[0]{balancerTag}, $rules->[1]{balancerTag},
        'different pools get different balancer tags';

    my $cached_pool = select_least_ping $final, fallback => $direct;
    my $cached_route = merge_ordered(
        connect_if({ domains => ['domain:c.example'] }, $cached_pool),
        connect_if({ ips => ['8.8.8.8'] }, $cached_pool),
        connect_default($block),
    );
    my $cached_config = compile $cached_route;
    is scalar @{$cached_config->{routing}{balancers}}, 1,
        'reused pool object compiles to one balancer';
    is scalar @{$cached_config->{routing}{rules}}, 3,
        'distinct condition rules on the same pool stay separate';
    is $cached_config->{routing}{rules}[0]{balancerTag},
        $cached_config->{routing}{rules}[1]{balancerTag},
        'reused pool object rules share one balancer';
};

subtest 'default outbound follows explicit balancer fallback' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $pool = select_least_ping $final, fallback => $block;
    my $route = merge_ordered(
        connect_if({ domains => ['domain:a.example'] }, $direct),
        connect_default($pool),
    );
    my $config = compile $route;
    my $balancer = $config->{routing}{balancers}[0];
    is $config->{outbounds}[0]{tag}, $balancer->{fallbackTag},
        'fallback outbound is first when catch-all targets balancer';
    is $config->{outbounds}[0]{protocol}, 'blackhole', 'explicit fallback protocol preserved';
    is $config->{routing}{rules}[1]{balancerTag}, $balancer->{tag},
        'catch-all rule targets balancer';
};

subtest 'missing default and unreachable warning' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $partial = connect_if { domains => ['domain:example.com'] }, $direct;
    eval { compile $partial };
    like $@, qr/does not cover all traffic/, 'missing default rejected';

    my $route = merge_ordered(
        connect_default($direct),
        connect_if({ domains => ['domain:example.com'] }, $final),
    );
    my @warnings;
    {
        local $SIG{__WARN__} = sub { push @warnings, @_ };
        my $config = compile $route;
        is scalar @{$config->{routing}{rules}}, 2, 'unreachable branch still emitted after warning';
    }
    like join('', @warnings), qr/after catch-all condition is unreachable/,
        'branch after catch-all warns';
};

subtest 'condition helper functions' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $route = merge_ordered(
        connect_if(domains(geosite('category-ads-all')), $block),
        connect_if(
            conditions(
                domains('alpha.example', 'full:exact.example', 'keyword:internal', geosite('cn')),
                ips('10.0.0.0/8', geoip('private')),
                { inboundTags => ['socks'], port => '443' },
            ),
            $direct,
        ),
        connect_default($final),
    );
    my $config = compile $route;
    my $rules = $config->{routing}{rules};
    is scalar @$rules, 3, 'condition helpers lower into separate rules';
    is_deeply $rules->[0]{domain}, ['geosite:category-ads-all'],
        'domains with geosite entry works';
    is_deeply $rules->[1]{domain},
        ['domain:alpha.example', 'full:exact.example', 'keyword:internal', 'geosite:cn'],
        'bare domain names become domain subdomain matches and explicit prefixes pass through';
    is_deeply $rules->[1]{ip}, ['10.0.0.0/8', 'geoip:private'],
        'ips combines CIDR and geoip entries';
    is_deeply $rules->[1]{inboundTag}, ['socks'], 'conditions merges plain condition fields';
    is $rules->[1]{port}, '443', 'conditions preserves scalar condition fields';

    eval { domains() };
    like $@, qr/at least one domain entry/, 'domains requires entries';
    eval { domains(undef) };
    like $@, qr/non-empty scalar/, 'domains rejects undefined entry';
    eval { domains({}) };
    like $@, qr/non-empty scalar/, 'domains rejects reference entry';
    eval { domains('bogus:example.com') };
    like $@, qr/unknown matcher prefix/, 'domains rejects unknown matcher prefix';

    eval { ips() };
    like $@, qr/at least one IP entry/, 'ips requires entries';
    eval { ips('') };
    like $@, qr/non-empty scalar/, 'ips rejects empty entry';

    eval { geosite() };
    like $@, qr/exactly one category name/, 'geosite requires one argument';
    eval { geosite('') };
    like $@, qr/non-empty scalar/, 'geosite rejects empty category';
    eval { geosite('geosite:cn') };
    like $@, qr/should not include the geosite: prefix/, 'geosite rejects prefixed input';
    eval { geoip('geoip:cn') };
    like $@, qr/should not include the geoip: prefix/, 'geoip rejects prefixed input';

    eval { conditions() };
    like $@, qr/at least one condition fragment/, 'conditions requires fragments';
    eval { conditions({ port => '443' }, { port => '80' }) };
    like $@, qr/more than once/, 'conditions rejects duplicate condition fields';
    eval { conditions('bad') };
    like $@, qr/expects condition hash references/, 'conditions rejects non-hash fragments';
};

subtest 'ordered and unordered merges support nesting and optimization' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();

    my $route = merge_ordered(
        merge_unordered(
            connect_if(domains('alpha.example'), $direct),
            connect_if(ips('1.1.1.1'), $block),
            connect_if(domains('beta.example'), $direct),
        ),
        merge_unordered(
            connect_if(domains('google.com'), $block),
            connect_if(domains('facebook.com'), $block),
        ),
        connect_default($final),
    );
    my $config = compile $route;
    my $rules = $config->{routing}{rules};
    is scalar @$rules, 4, 'unordered groups merge same-target rules and stay separate';

    my ($group_1_direct_index) = grep {
        ($rules->[$_]{outboundTag} // '') eq 'rdsl_out__direct'
            && defined($rules->[$_]{domain})
    } 0 .. $#$rules;
    is_deeply $rules->[$group_1_direct_index]{domain},
        ['domain:alpha.example', 'domain:beta.example'],
        'non-adjacent domain rules in the same unordered group are merged';

    my ($group_1_block_index) = grep {
        ($rules->[$_]{outboundTag} // '') eq 'rdsl_out__block'
            && defined($rules->[$_]{ip})
    } 0 .. $#$rules;
    ok defined($group_1_block_index), 'unordered group keeps the ip rule';
    ok $group_1_block_index < $group_1_direct_index,
        'unordered group rules are sorted deterministically';

    my ($group_2_index) = grep {
        defined($rules->[$_]{domain})
            && (($rules->[$_]{domain}[0] // '') eq 'domain:google.com')
    } 0 .. $#$rules;
    is_deeply $rules->[$group_2_index]{domain},
        ['domain:google.com', 'domain:facebook.com'],
        'second unordered group merges its domain rules';
    ok $group_1_block_index < $group_2_index
        && $group_1_direct_index < $group_2_index,
        'ordered merge keeps all rules of the first group before the second group';
    is $rules->[-1]{outboundTag}, 'rdsl_out__final',
        'default branch remains last after nested merges';

    my $nested_ordered = compile merge_ordered(
        merge_ordered(
            connect_if(domains('first.example'), $direct),
            connect_if(domains('second.example'), $block),
        ),
        connect_if(domains('third.example'), $direct),
        connect_default($final),
    );
    is_deeply [
        map { $_->{domain}[0] // $_->{network} }
            @{$nested_ordered->{routing}{rules}}
    ], [
        'domain:first.example',
        'domain:second.example',
        'domain:third.example',
        'tcp,udp',
    ], 'nested merge_ordered preserves the original rule order';

    my @warnings;
    {
        local $SIG{__WARN__} = sub { push @warnings, @_ };
        my $unordered_with_default = compile merge_unordered(
            connect_default($block),
            connect_if(domains('direct.example'), $direct),
        );
        my $unordered_rules = $unordered_with_default->{routing}{rules};
        is $unordered_rules->[0]{domain}[0], 'domain:direct.example',
            'conditional rule comes before catch-all in an unordered group';
        is $unordered_rules->[1]{network}, 'tcp,udp',
            'catch-all stays last in an unordered group';
        is_deeply \@warnings, [],
            'catch-all sorted last does not produce an unreachable warning';
    }

    my $deduped = compile merge_ordered(
        merge_unordered(
            connect_if(domains('dup.example'), $direct),
            connect_if(domains('dup.example'), $direct),
        ),
        connect_default($final),
    );
    is scalar @{$deduped->{routing}{rules}}, 2,
        'identical rules in an unordered group are deduplicated';

    my $inverse = compile merge_ordered(
        merge_unordered(
            connect_if(ips('10.0.0.0/8', '!10.0.0.1'), $direct),
            connect_if(ips('10.1.0.0/16'), $direct),
            connect_if(ips('2001:db8::/32'), $direct),
        ),
        connect_default($final),
    );
    my $inverse_rules = $inverse->{routing}{rules};
    is scalar @$inverse_rules, 3,
        'unordered merge keeps inverse ip rules separate from mergeable rules';
    my @merged_ip_lists = map { $_->{ip} } grep { defined $_->{ip} } @$inverse_rules;
    my ($merged_positive) = grep {
        @$_ == 2 && !(grep { /^!/ } @$_)
    } @merged_ip_lists;
    is_deeply $merged_positive, ['10.1.0.0/16', '2001:db8::/32'],
        'positive ip rules merge across positions in an unordered group';

    eval { merge_ordered() };
    like $@, qr/requires at least one route/, 'merge_ordered requires routes';
    eval { merge_unordered() };
    like $@, qr/requires at least one route/, 'merge_unordered requires routes';
    eval { merge_ordered(connect_default($final), 'bad') };
    like $@, qr/expects route values/, 'merge_ordered rejects non-route child';
};

subtest 'nested merges preserve block boundaries' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();

    my $ordered_nested = compile merge_ordered(
        merge_unordered(
            connect_if(domains('a.example'), $direct),
            connect_if(domains('b.example'), $direct),
        ),
        merge_ordered(
            connect_if(domains('c.example'), $block),
            connect_if(domains('d.example'), $final),
        ),
        connect_default($block),
    );
    my $ordered_rules = $ordered_nested->{routing}{rules};
    is scalar @$ordered_rules, 4,
        'ordered parent flattens ordered child while unordered group stays before it';
    is_deeply $ordered_rules->[0]{domain},
        ['domain:a.example', 'domain:b.example'],
        'rules inside unordered group are combined';
    is $ordered_rules->[0]{outboundTag}, 'rdsl_out__direct',
        'combined unordered group keeps its target';
    is_deeply $ordered_rules->[1]{domain}, ['domain:c.example'],
        'ordered child first branch follows the unordered group';
    is $ordered_rules->[1]{outboundTag}, 'rdsl_out__block',
        'ordered child first branch keeps its target';
    is_deeply $ordered_rules->[2]{domain}, ['domain:d.example'],
        'ordered child second branch keeps its order';
    is $ordered_rules->[2]{outboundTag}, 'rdsl_out__final',
        'ordered child second branch keeps its target';
    is $ordered_rules->[3]{network}, 'tcp,udp',
        'default branch remains after nested groups';

    my $unordered_nested = compile merge_ordered(
        merge_unordered(
            merge_ordered(
                connect_if(domains('e.example'), $direct),
                connect_if(domains('f.example'), $block),
            ),
            connect_if(domains('g.example'), $direct),
            connect_if(domains('h.example'), $direct),
        ),
        connect_default($final),
    );
    my $unordered_rules = $unordered_nested->{routing}{rules};
    is scalar @$unordered_rules, 4,
        'unordered parent keeps ordered child block and combines direct leaf rules';
    my ($direct_leaf_index) = grep {
        defined($unordered_rules->[$_]{domain})
            && $unordered_rules->[$_]{domain}[0] eq 'domain:g.example'
    } 0 .. $#{$unordered_rules};
    is_deeply $unordered_rules->[$direct_leaf_index]{domain},
        ['domain:g.example', 'domain:h.example'],
        'direct leaf rules in unordered parent are combined across positions';
    is $unordered_rules->[$direct_leaf_index]{outboundTag}, 'rdsl_out__direct',
        'combined direct leaf rules keep their target';
    my ($block_first_index) = grep {
        defined($unordered_rules->[$_]{domain})
            && $unordered_rules->[$_]{domain}[0] eq 'domain:e.example'
    } 0 .. $#{$unordered_rules};
    my ($block_second_index) = grep {
        defined($unordered_rules->[$_]{domain})
            && $unordered_rules->[$_]{domain}[0] eq 'domain:f.example'
    } 0 .. $#{$unordered_rules};
    is $block_second_index, $block_first_index + 1,
        'nested ordered block stays contiguous';
    is $unordered_rules->[$block_first_index]{outboundTag}, 'rdsl_out__direct',
        'nested ordered block first rule keeps order and target';
    is $unordered_rules->[$block_second_index]{outboundTag}, 'rdsl_out__block',
        'nested ordered block second rule keeps order and target';
    is_deeply $unordered_rules->[$block_first_index]{domain},
        ['domain:e.example'],
        'nested ordered block rules are not combined with parent direct leaves';

    my $nested_ordered_simplification = compile merge_ordered(
        merge_ordered(
            connect_if(domains('i.example'), $direct),
            connect_if(domains('j.example'), $direct),
        ),
        connect_if(domains('k.example'), $direct),
        connect_default($block),
    );
    my $nested_ordered_rules = $nested_ordered_simplification->{routing}{rules};
    is scalar @$nested_ordered_rules, 2,
        'ordered parent flattens child ordered merges';
    is_deeply $nested_ordered_rules->[0]{domain},
        ['domain:i.example', 'domain:j.example', 'domain:k.example'],
        'flattened ordered direct leaves merge in order';

    my $nested_unordered_simplification = compile merge_ordered(
        merge_unordered(
            merge_unordered(
                connect_if(domains('l.example'), $direct),
                connect_if(domains('m.example'), $direct),
            ),
            connect_if(domains('n.example'), $block),
            connect_if(domains('o.example'), $direct),
        ),
        connect_default($block),
    );
    my $nested_unordered_rules = $nested_unordered_simplification->{routing}{rules};
    is scalar @$nested_unordered_rules, 3,
        'unordered parent flattens child unordered merges';
    my ($merged_direct_index) = grep {
        ($nested_unordered_rules->[$_]{outboundTag} // '') eq 'rdsl_out__direct'
    } 0 .. $#{$nested_unordered_rules};
    is_deeply $nested_unordered_rules->[$merged_direct_index]{domain},
        ['domain:l.example', 'domain:m.example', 'domain:o.example'],
        'flattened unordered direct leaves merge across nested groups';

    my $wrapped_merge = compile merge_ordered(
        connect_if(
            { inboundTags => ['socks'] },
            merge_unordered(
                connect_if(domains('p.example'), $direct),
                connect_if(domains('q.example'), $direct),
            ),
        ),
        connect_default($block),
    );
    my $wrapped_rules = $wrapped_merge->{routing}{rules};
    is scalar @$wrapped_rules, 2,
        'connect_if wrapping a merge preserves the inner merge behavior';
    is_deeply $wrapped_rules->[0]{domain},
        ['domain:p.example', 'domain:q.example'],
        'wrapped unordered leaves are combined';
    is_deeply $wrapped_rules->[0]{inboundTag}, ['socks'],
        'inherited condition applies to wrapped leaves';
};

subtest 'outbound simplification merges equivalent roles and configurations' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();

    my $hop_route = compile merge_ordered(
        connect_if(
            { domains => ['domain:a.example'] },
            (connect_through $relay_1, $final),
        ),
        connect_default($relay_1),
    );
    my @hop_outbounds = grep {
        index($_->{tag}, 'rdsl_hop') == 0
    } @{$hop_route->{outbounds}};
    is scalar @hop_outbounds, 1,
        'relay hop and default target share one outbound';
    is $hop_outbounds[0]{tag}, 'rdsl_hop_out__relay_1',
        'merged tag lists roles in lexicographic order';
    is $hop_route->{routing}{rules}[1]{outboundTag}, 'rdsl_hop_out__relay_1',
        'default rule points to merged outbound';
    is outbound_by_tag($hop_route, 'rdsl_out__final')
        ->{streamSettings}{sockopt}{dialerProxy},
        'rdsl_hop_out__relay_1',
        'dialerProxy points to merged relay outbound';

    my $pool = select_least_ping $final, fallback => $final;
    my $pool_config = compile merge_ordered(
        connect_if({ domains => ['domain:a.example'] }, $pool),
        connect_default($block),
    );
    my $balancer = $pool_config->{routing}{balancers}[0];
    is scalar @{$pool_config->{outbounds}}, 2,
        'shared candidate and fallback generate one outbound plus default';
    is $balancer->{fallbackTag}, 'rdsl_lb1_out__final',
        'fallbackTag points to merged candidate and fallback outbound';
    my @selectable = outbounds_with_tag_prefix(
        $pool_config,
        $balancer->{selector}[0],
    );
    is scalar @selectable, 1,
        'candidate selector covers merged candidate and fallback outbound';
    is $selectable[0]{tag}, 'rdsl_lb1_out__final',
        'candidate selector keeps merged role tag';
    is_deeply $pool_config->{observatory}{subjectSelector}, ['rdsl_lb1_'],
        'observatory covers merged candidate prefix';

    my $direct_copy = { %$direct, tag => 'zig_direct' };
    my $structural = compile merge_ordered(
        connect_if(domains('a.example'), $direct),
        connect_if(domains('b.example'), $direct_copy),
        connect_default($block),
    );
    my @freedom = grep { $_->{protocol} eq 'freedom' } @{$structural->{outbounds}};
    is scalar @freedom, 1, 'structurally identical outbounds are merged';
    is $freedom[0]{tag}, 'rdsl_out__direct',
        'merged tag chooses lexicographically smallest base';
    is $structural->{routing}{rules}[0]{outboundTag}, 'rdsl_out__direct',
        'first rule points to merged outbound';
    is $structural->{routing}{rules}[1]{outboundTag}, 'rdsl_out__direct',
        'second rule points to merged outbound';
};

subtest 'nested pool candidates expand into outer candidates' => sub {
    my ($final, $relay_1, $relay_2, $direct, $block) = make_outbounds();
    my $inner = select_least_ping $final, $relay_1, fallback => $relay_2;
    my $outer = select_least_ping $inner, $direct, fallback => $block;
    my $config = compile merge_ordered(
        connect_if({ domains => ['domain:a.example'] }, $outer),
        connect_default($inner),
    );
    my $balancers = $config->{routing}{balancers};
    is scalar @$balancers, 2, 'outer and inner pools emit two balancers';
    my $rules = $config->{routing}{rules};
    my ($outer_balancer) = grep {
        $_->{tag} eq $rules->[0]{balancerTag}
    } @$balancers;
    my ($inner_balancer) = grep {
        $_->{tag} eq $rules->[1]{balancerTag}
    } @$balancers;
    is_deeply $outer_balancer->{selector}, ['rdsl_lb1_'],
        'outer selector covers expanded inner candidates and own candidate';
    my @outer_candidates = outbounds_with_tag_prefix(
        $config,
        $outer_balancer->{selector}[0],
    );
    is scalar @outer_candidates, 3,
        'outer balancer exposes inner candidates plus own candidate';
    is $outer_balancer->{fallbackTag}, 'rdsl_out__block',
        'outer balancer keeps its own fallback';
    is_deeply $inner_balancer->{selector}, ['rdsl_lb1_lb2_'],
        'inner selector targets shared candidate tags';
    my @inner_candidates = outbounds_with_tag_prefix(
        $config,
        $inner_balancer->{selector}[0],
    );
    is scalar @inner_candidates, 2, 'inner balancer keeps only its candidates';
    is $inner_balancer->{fallbackTag}, 'rdsl_out__relay_2',
        'inner balancer keeps its own fallback';

    my $outer_only = select_least_ping $inner, $direct, fallback => $block;
    my $standalone = compile connect_default $outer_only;
    is scalar @{$standalone->{routing}{balancers}}, 1,
        'pool used only as nested candidate emits only outer balancer';
    my @standalone_tags = map { $_->{tag} } @{$standalone->{outbounds}};
    ok !grep({ $_ eq 'rdsl_out__relay_2' } @standalone_tags),
        'inner pool fallback is not promoted into outer balancer';
    is_deeply $standalone->{observatory}{subjectSelector}, ['rdsl_lb1_'],
        'observatory covers expanded outer candidates';
};

done_testing();
