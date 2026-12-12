package Route::DSL;

use strict;
use warnings;
use Exporter 'import';
use JSON::PP ();
use Route::DSL::Route ();
use Route::DSL::Compiler ();

our @EXPORT_OK = qw(
    to_json true
    connect_through select_least_ping connect_if connect_default
    merge_ordered merge_unordered compile
    domains ips geosite geoip conditions
);

# JSON 布尔值，目标软件的 bool 字段不接受数字 1。
sub true { return JSON::PP::true() }

# JSON 序列化：键排序保证输出稳定，缩进格式便于查看。
sub to_json {
    my ($data) = @_;
    my $json = JSON::PP->new->canonical(1)->utf8(0)->indent(1)->space_after(1);
    return $json->encode($data);
}

sub connect_through {
    return Route::DSL::Route::connect_through(@_);
}

sub select_least_ping {
    return Route::DSL::Route::select_least_ping(@_);
}

sub connect_if {
    return Route::DSL::Route::connect_if(@_);
}

sub connect_default {
    return Route::DSL::Route::connect_default(@_);
}

sub merge_ordered {
    return Route::DSL::Route::merge_ordered(@_);
}

sub merge_unordered {
    return Route::DSL::Route::merge_unordered(@_);
}

sub domains {
    return Route::DSL::Route::domains(@_);
}

sub ips {
    return Route::DSL::Route::ips(@_);
}

sub geosite {
    return Route::DSL::Route::geosite(@_);
}

sub geoip {
    return Route::DSL::Route::geoip(@_);
}

sub conditions {
    return Route::DSL::Route::conditions(@_);
}

sub compile {
    return Route::DSL::Compiler::compile(@_);
}

1;
