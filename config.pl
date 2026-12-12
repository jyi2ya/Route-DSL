#!/usr/bin/env perl
# 路由配置 DSL 完整示例：perl config.pl > config.json

use strict;
use warnings;
use FindBin qw($Bin);
use lib "$Bin/lib";
use Route::DSL qw(
    connect_through select_least_ping connect_if connect_default
    merge_ordered merge_unordered compile
    conditions domains ips geosite geoip to_json true
);

sub socks_outbound {
    my ($tag, $address, $port) = @_;
    return {
        tag      => $tag,
        protocol => 'socks',
        settings => {
            servers => [
                { address => $address, port => $port },
            ],
        },
    };
}

my $direct = { tag => 'direct', protocol => 'freedom', settings => {} };
my $block  = { tag => 'block',  protocol => 'blackhole', settings => {} };

my $relay  = socks_outbound('relay',  'relay.example',  1080);
my $exit_a = socks_outbound('exit-a', 'exit-a.example', 1080);
my $exit_b = socks_outbound('exit-b', 'exit-b.example', 1080);
my $exit_c = socks_outbound('exit-c', 'exit-c.example', 1080);

# 链式代理只需组合出站，中转链路的关联字段由编译器生成。
my $premium = connect_through($relay, $exit_a);

# 候选池可以嵌套，fallback 必须显式指定；同一个出站对象可同时承担多个角色。
my $fast_pool = select_least_ping(
    $premium,
    $exit_b,
    fallback => $direct,
);
my $all_pool = select_least_ping(
    $fast_pool,
    connect_through($relay, $exit_c),
    fallback => $direct,
);

# 嵌套路由：入站条件与外层条件自动合并，内层未命中的流量会 fallthrough。
my $office = merge_ordered(
    connect_if(domains('docs.office.example'), $direct),
    connect_default($premium),
);

# merge_unordered 会合并同目标的直接叶规则，并保持嵌套子块的边界。
my $direct_rules = merge_unordered(
    connect_if(domains('cdn-a.example'), $direct),
    connect_if(domains('cdn-b.example'), $direct),
    connect_if(domains('cdn-c.example'), $direct),
    connect_if(ips('10.0.0.0/8', geoip('private')), $direct),
    connect_if(
        conditions(domains('partner.example'), ips('198.51.100.0/24')),
        $direct,
    ),
);

my $route = merge_ordered(
    connect_if(domains(geosite('category-ads-all')), $block),
    connect_if({ inboundTags => ['office'] }, $office),
    merge_unordered(
        $direct_rules,
        connect_if(domains('media.example', 'assets.example'), $fast_pool),
        connect_if(ips(geoip('cn')), $direct),
    ),
    connect_default($all_pool),
);

my $config = compile(
    $route,
    base => {
        log => { loglevel => 'warning' },
        dns => { servers => ['localhost'] },
        inbounds => [
            {
                tag      => 'socks',
                protocol => 'socks',
                port     => 10808,
                listen   => '127.0.0.1',
                settings => { auth => 'noauth', udp => true() },
            },
        ],
    },
    domainStrategy => 'IPIfNonMatch',
    observatory => {
        probeURL          => 'https://www.gstatic.com/generate_204',
        probeInterval     => '15s',
        enableConcurrency => true(),
    },
);

print to_json($config), "\n";
