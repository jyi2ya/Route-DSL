package Route::DSL::Compiler;

use strict;
use warnings;
use Exporter 'import';
use JSON::PP ();
use Scalar::Util qw(blessed refaddr);
use Route::DSL::Route qw(
    is_route is_least_ping_pool concrete_outbound_hops
    route_kind route_alternatives route_children
    least_ping_pool_candidates least_ping_pool_fallback
    combine_conditions condition_is_catch_all condition_to_rule_fields deep_copy
);

our @EXPORT_OK = qw(compile);

my $JSON = JSON::PP->new->canonical(1)->allow_nonref(1);

my %DOMAIN_STRATEGIES = (
    asis           => 'AsIs',
    ipifnonmatch   => 'IPIfNonMatch',
    ipondemand     => 'IPOnDemand',
);

my @MERGABLE_UNORDERED_FIELDS = qw(
    domain ip sourceIP localIP inboundTag user protocol process localOS
);

my %MERGABLE_LIST_FIELDS = map { $_ => 1 } @MERGABLE_UNORDERED_FIELDS;

my %INVERSE_LIST_FIELDS = map { $_ => 1 } qw(
    ip sourceIP localIP
);

sub _json_equal {
    my ($left, $right) = @_;
    return $JSON->encode($left) eq $JSON->encode($right);
}

sub _to_json_boolean {
    my ($value, $name) = @_;
    die "Route::DSL: $name must be a boolean\n" unless defined $value;
    if (ref $value) {
        die "Route::DSL: $name must be a boolean\n"
            unless blessed($value) && $value->isa('JSON::PP::Boolean');
        return $value;
    }
    return $value ? JSON::PP::true() : JSON::PP::false();
}

sub _nonempty_string_option {
    my ($options, $key, $default, $name) = @_;
    return $default unless exists $options->{$key};
    my $value = $options->{$key};
    die "Route::DSL: $name must be a non-empty string\n"
        unless defined($value) && !ref($value) && length($value);
    return $value;
}

sub _make_leaf {
    my ($condition, $target) = @_;
    return {
        kind      => 'leaf',
        condition => $condition,
        target    => $target,
    };
}

sub _make_ordered {
    my (@nodes) = @_;
    die "Route::DSL: internal compiler error: ordered branch has no children\n"
        unless @nodes;
    my @children;
    for my $node (@nodes) {
        if ($node->{kind} eq 'ordered') {
            push @children, @{$node->{children}};
        } else {
            push @children, $node;
        }
    }
    return @children == 1
        ? $children[0]
        : { kind => 'ordered', children => \@children };
}

sub _make_unordered {
    my (@nodes) = @_;
    die "Route::DSL: internal compiler error: unordered branch has no children\n"
        unless @nodes;
    my @children;
    for my $node (@nodes) {
        if ($node->{kind} eq 'unordered') {
            push @children, @{$node->{children}};
        } else {
            push @children, $node;
        }
    }
    return @children == 1
        ? $children[0]
        : { kind => 'unordered', children => \@children };
}

# 把公开路由表达式规范化为 leaf、ordered、unordered 三类内部节点。
# 父节点为 ordered 时提升展开子 ordered，父节点为 unordered 时提升展开子 unordered。
sub _normalize_route {
    my ($route, $inherited_condition, $active_routes) = @_;
    my $route_id = refaddr($route);
    die "Route::DSL: route contains a cycle and cannot be compiled\n"
        if $active_routes->{$route_id};
    $active_routes->{$route_id} = 1;

    my $route_node_kind = route_kind($route);
    my $normalized;
    if ($route_node_kind eq 'branches') {
        my @alternatives;
        for my $alternative (@{ route_alternatives($route) }) {
            my $combined_condition = combine_conditions(
                $inherited_condition,
                $alternative->{condition},
            );
            my $target = $alternative->{target};
            if (is_route($target)) {
                push @alternatives, _normalize_route(
                    $target,
                    $combined_condition,
                    $active_routes,
                );
            } else {
                push @alternatives, _make_leaf($combined_condition, $target);
            }
        }
        $normalized = @alternatives == 1
            ? $alternatives[0]
            : _make_ordered(@alternatives);
    } elsif ($route_node_kind eq 'ordered_merge'
        || $route_node_kind eq 'unordered_merge') {
        my @children;
        for my $child (@{ route_children($route) }) {
            push @children, _normalize_route(
                $child,
                $inherited_condition,
                $active_routes,
            );
        }
        $normalized = $route_node_kind eq 'ordered_merge'
            ? _make_ordered(@children)
            : _make_unordered(@children);
    } else {
        die "Route::DSL: internal compiler error: unknown route kind '$route_node_kind'\n";
    }

    delete $active_routes->{$route_id};
    return $normalized;
}

sub _lower_normalized_leaf {
    my ($state, $leaf) = @_;
    my $lowered = _lower_route_target($state, $leaf->{target});
    return {
        condition   => $leaf->{condition},
        target_kind => $lowered->{kind},
        target_tag  => $lowered->{tag},
    };
}

sub _compile_ordered_branch {
    my ($state, $node) = @_;
    my @records;
    my $previous_was_leaf = 0;
    for my $child (@{ $node->{children} }) {
        if ($child->{kind} eq 'leaf') {
            my $record = _lower_normalized_leaf($state, $child);
            if ($previous_was_leaf && @records) {
                my $merged = _try_merge_records($records[-1], $record);
                if (defined $merged) {
                    $records[-1] = $merged;
                    next;
                }
            }
            push @records, $record;
            $previous_was_leaf = 1;
        } elsif ($child->{kind} eq 'unordered') {
            push @records, _compile_unordered_branch($state, $child);
            $previous_was_leaf = 0;
        } else {
            die "Route::DSL: internal compiler error: ordered branch contains '$child->{kind}' child\n";
        }
    }
    return @records;
}

sub _block_sort_key {
    my ($block) = @_;
    my $has_catch_all = 0;
    for my $record (@$block) {
        if (condition_is_catch_all($record->{condition})) {
            $has_catch_all = 1;
            last;
        }
    }
    my $records_key = $JSON->encode([
        map {
            {
                condition   => $_->{condition},
                target_kind => $_->{target_kind},
                target_tag  => $_->{target_tag},
            }
        } @$block
    ]);
    return $has_catch_all . "\0" . $records_key;
}

# 无序分支只重排和合并直接叶规则。
# 嵌套有序分支保持连续和内部顺序，只调整块之间的顺序。
sub _compile_unordered_branch {
    my ($state, $node) = @_;
    my (@leaf_children, @ordered_children);
    for my $child (@{ $node->{children} }) {
        if ($child->{kind} eq 'leaf') {
            push @leaf_children, $child;
        } elsif ($child->{kind} eq 'ordered') {
            push @ordered_children, $child;
        } else {
            die "Route::DSL: internal compiler error: unordered branch contains '$child->{kind}' child\n";
        }
    }

    my @regular_direct_records;
    my @catch_all_direct_records;
    if (@leaf_children) {
        my @lowered = map {
            _lower_normalized_leaf($state, $_)
        } @leaf_children;
        my @optimized = _optimize_unordered_records(\@lowered);
        for my $record (@optimized) {
            if (condition_is_catch_all($record->{condition})) {
                push @catch_all_direct_records, $record;
            } else {
                push @regular_direct_records, $record;
            }
        }
    }

    my @blocks = map {
        [ _compile_ordered_branch($state, $_) ]
    } @ordered_children;
    @blocks = map { $_->[1] } sort { $a->[0] cmp $b->[0] }
        map { [ _block_sort_key($_), $_ ] } @blocks;

    return (
        @regular_direct_records,
        (map { @$_ } @blocks),
        @catch_all_direct_records,
    );
}

sub _compile_normalized_node {
    my ($state, $node) = @_;
    return _lower_normalized_leaf($state, $node)
        if $node->{kind} eq 'leaf';
    return _compile_ordered_branch($state, $node)
        if $node->{kind} eq 'ordered';
    return _compile_unordered_branch($state, $node)
        if $node->{kind} eq 'unordered';
    die "Route::DSL: internal compiler error: unknown normalized node kind '$node->{kind}'\n";
}

sub _allocate_outbound_tag {
    my ($state, $role, $raw_outbound) = @_;
    my $base;
    if (defined($raw_outbound->{tag})
        && !ref($raw_outbound->{tag})
        && length($raw_outbound->{tag})) {
        $base = $raw_outbound->{tag};
    } elsif (defined($raw_outbound->{protocol})
        && !ref($raw_outbound->{protocol})
        && length($raw_outbound->{protocol})) {
        $base = $raw_outbound->{protocol};
    } else {
        $base = 'outbound';
    }
    $base =~ s/[^A-Za-z0-9_.-]+/_/g;
    $base = 'outbound' unless length $base;

    my $tag_prefix = "rdsl_${role}__";
    my $candidate = $tag_prefix . $base;
    my $suffix = 2;
    while (exists $state->{used_tags}{$candidate}) {
        $candidate = $tag_prefix . $base . '_' . $suffix;
        $suffix++;
    }
    $state->{used_tags}{$candidate} = 1;
    $state->{outbound_metadata}{$candidate} = {
        base  => $base,
        roles => { $role => 1 },
    };
    return $candidate;
}

sub _set_dialer_proxy {
    my ($outbound, $dialer_proxy_tag) = @_;
    $outbound->{streamSettings} = {}
        unless defined $outbound->{streamSettings};
    $outbound->{streamSettings}{sockopt} = {}
        unless defined $outbound->{streamSettings}{sockopt};
    $outbound->{streamSettings}{sockopt}{dialerProxy} = $dialer_proxy_tag;
}

sub _lower_concrete_outbound {
    my ($state, $expression, $final_role) = @_;
    my $hops = concrete_outbound_hops($expression, 'outbound expression');
    my $previous_tag;
    my $final_tag;

    for my $index (0 .. $#$hops) {
        my $is_final = $index == $#$hops;
        my $role = $is_final ? $final_role : 'hop';
        my $tag = _allocate_outbound_tag($state, $role, $hops->[$index]);
        my $outbound = deep_copy($hops->[$index]);
        $outbound->{tag} = $tag;
        _set_dialer_proxy($outbound, $previous_tag)
            if defined $previous_tag;
        push @{$state->{outbounds}}, $outbound;
        $previous_tag = $tag;
        $final_tag = $tag if $is_final;
    }

    die "Route::DSL: internal compiler error: outbound chain has no hops\n"
        unless defined $final_tag;
    return $final_tag;
}

sub _lower_reusable_outbound {
    my ($state, $expression) = @_;
    my $key = refaddr($expression);
    if (defined $state->{route_outbound_cache}{$key}) {
        return $state->{route_outbound_cache}{$key};
    }
    my $tag = _lower_concrete_outbound($state, $expression, 'out');
    $state->{route_outbound_cache}{$key} = $tag;
    return $tag;
}

sub _allocate_balancer_tag {
    my ($state) = @_;
    my $balancer_id = $state->{next_balancer_id}++;
    my $tag = "rdsl_balancer_$balancer_id";
    my $suffix = 2;
    while (exists $state->{used_tags}{$tag}) {
        $tag = "rdsl_balancer_${balancer_id}_$suffix";
        $suffix++;
    }
    $state->{used_tags}{$tag} = 1;
    return ($tag, $balancer_id);
}

sub _expand_nested_pool_candidates {
    my ($pool, $active_pools) = @_;
    my @expanded;
    for my $candidate (@{ least_ping_pool_candidates($pool) }) {
        if (is_least_ping_pool($candidate)) {
            my $candidate_id = refaddr($candidate);
            die "Route::DSL: select_least_ping candidate pools contain a cycle\n"
                if $active_pools->{$candidate_id};
            $active_pools->{$candidate_id} = 1;
            push @expanded, _expand_nested_pool_candidates($candidate, $active_pools);
            delete $active_pools->{$candidate_id};
        } else {
            push @expanded, $candidate;
        }
    }
    return @expanded;
}

sub _lower_least_ping_pool {
    my ($state, $pool) = @_;
    my $pool_key = refaddr($pool);
    return $state->{pool_balancer_cache}{$pool_key}
        if defined $state->{pool_balancer_cache}{$pool_key};

    my ($balancer_tag, $balancer_id) = _allocate_balancer_tag($state);
    my $candidate_role = "lb$balancer_id";
    $state->{balancer_candidate_roles}{$balancer_tag} = $candidate_role;

    for my $candidate (_expand_nested_pool_candidates(
        $pool,
        { $pool_key => 1 },
    )) {
        _lower_concrete_outbound($state, $candidate, $candidate_role);
    }
    my $fallback_tag = _lower_reusable_outbound(
        $state,
        least_ping_pool_fallback($pool),
    );

    push @{$state->{balancers}}, {
        tag         => $balancer_tag,
        selector    => [],
        fallbackTag => $fallback_tag,
        strategy    => { type => 'leastPing' },
    };
    $state->{pool_balancer_cache}{$pool_key} = $balancer_tag;
    return $balancer_tag;
}

sub _lower_route_target {
    my ($state, $target) = @_;
    if (is_least_ping_pool($target)) {
        return {
            kind => 'balancerTag',
            tag  => _lower_least_ping_pool($state, $target),
        };
    }
    return {
        kind => 'outboundTag',
        tag  => _lower_reusable_outbound($state, $target),
    };
}

sub _has_inverse_entry {
    my ($list) = @_;
    for my $item (@$list) {
        return 1 if $item =~ /^!/;
    }
    return 0;
}

sub _dedupe_records {
    my ($records) = @_;
    my %seen;
    my @unique;
    for my $record (@$records) {
        my $key = $record->{target_kind}
            . "\0" . $record->{target_tag}
            . "\0" . $JSON->encode($record->{condition});
        next if $seen{$key}++;
        push @unique, $record;
    }
    return \@unique;
}

sub _merge_unordered_records_on_field {
    my ($records, $field) = @_;
    my (%groups, @output);
    for my $record (@$records) {
        my $condition = $record->{condition};
        my $value = $condition->{$field};
        if (!exists($condition->{$field})
            || ref($value) ne 'ARRAY'
            || ($INVERSE_LIST_FIELDS{$field} && _has_inverse_entry($value))) {
            push @output, $record;
            next;
        }

        my %other_fields = map {
            $_ => $condition->{$_}
        } grep { $_ ne $field } keys %$condition;
        my $group_key = $record->{target_kind}
            . "\0" . $record->{target_tag}
            . "\0" . $JSON->encode(\%other_fields);
        if (!exists $groups{$group_key}) {
            $groups{$group_key} = {
                target_kind  => $record->{target_kind},
                target_tag   => $record->{target_tag},
                other_fields => \%other_fields,
                records      => [],
            };
        }
        push @{$groups{$group_key}{records}}, $record;
    }

    my $changed = 0;
    for my $group (values %groups) {
        my $group_records = $group->{records};
        if (@$group_records == 1) {
            push @output, $group_records->[0];
            next;
        }
        $changed = 1;
        my %seen_items;
        my @merged_list;
        for my $record (@$group_records) {
            for my $item (@{$record->{condition}{$field}}) {
                next if $seen_items{$item}++;
                push @merged_list, $item;
            }
        }
        my %merged_condition = map {
            $_ => deep_copy($group->{other_fields}{$_})
        } keys %{$group->{other_fields}};
        $merged_condition{$field} = \@merged_list;
        push @output, {
            condition   => \%merged_condition,
            target_kind => $group->{target_kind},
            target_tag  => $group->{target_tag},
        };
    }
    return (\@output, $changed);
}

sub _optimize_unordered_records {
    my ($records) = @_;
    my $current = _dedupe_records($records);
    while (1) {
        my $changed_any = 0;
        for my $field (@MERGABLE_UNORDERED_FIELDS) {
            my ($next, $changed) = _merge_unordered_records_on_field($current, $field);
            if ($changed) {
                $current = $next;
                $changed_any = 1;
            }
        }
        last unless $changed_any;
    }
    $current = _dedupe_records($current);

    my @sortable = map {
        {
            record    => $_,
            catch_all => condition_is_catch_all($_->{condition}),
            condition_key => $JSON->encode($_->{condition}),
        }
    } @$current;
    @sortable = sort {
        $a->{catch_all} <=> $b->{catch_all}
            || $a->{record}{target_kind} cmp $b->{record}{target_kind}
            || $a->{record}{target_tag} cmp $b->{record}{target_tag}
            || $a->{condition_key} cmp $b->{condition_key}
    } @sortable;
    return map { $_->{record} } @sortable;
}

sub _try_merge_records {
    my ($left, $right) = @_;
    return undef unless $left->{target_kind} eq $right->{target_kind}
        && $left->{target_tag} eq $right->{target_tag};

    my $left_condition = $left->{condition};
    my $right_condition = $right->{condition};
    if (_json_equal($left_condition, $right_condition)) {
        return {
            condition   => deep_copy($left_condition),
            target_kind => $left->{target_kind},
            target_tag  => $left->{target_tag},
        };
    }

    my @left_keys = sort keys %$left_condition;
    my @right_keys = sort keys %$right_condition;
    return undef unless join("\0", @left_keys) eq join("\0", @right_keys);

    my @differing_keys;
    for my $key (@left_keys) {
        push @differing_keys, $key
            unless _json_equal($left_condition->{$key}, $right_condition->{$key});
    }
    return undef unless @differing_keys == 1;

    my $merge_key = $differing_keys[0];
    return undef unless $MERGABLE_LIST_FIELDS{$merge_key};
    my $left_list = $left_condition->{$merge_key};
    my $right_list = $right_condition->{$merge_key};
    return undef unless ref($left_list) eq 'ARRAY' && ref($right_list) eq 'ARRAY';
    if ($INVERSE_LIST_FIELDS{$merge_key}) {
        return undef if _has_inverse_entry($left_list)
            || _has_inverse_entry($right_list);
    }

    my %seen;
    my @merged_list;
    for my $item (@$left_list, @$right_list) {
        next if $seen{$item}++;
        push @merged_list, $item;
    }
    my %merged_condition = map {
        $_ => deep_copy($left_condition->{$_})
    } @left_keys;
    $merged_condition{$merge_key} = \@merged_list;

    return {
        condition   => \%merged_condition,
        target_kind => $left->{target_kind},
        target_tag  => $left->{target_tag},
    };
}

sub _outbound_signature_for_tag {
    my ($by_tag, $tag, $cache, $active) = @_;
    return $cache->{$tag} if exists $cache->{$tag};
    die "Route::DSL: internal compiler error: outbound reference cycle at '$tag'\n"
        if $active->{$tag};
    my $outbound = $by_tag->{$tag};
    die "Route::DSL: internal compiler error: outbound '$tag' not found\n"
        unless defined $outbound;
    $active->{$tag} = 1;

    my $config = deep_copy($outbound);
    delete $config->{tag};
    my $dialer_tag;
    my $stream_settings = $config->{streamSettings};
    if (ref($stream_settings) eq 'HASH'
        && ref($stream_settings->{sockopt}) eq 'HASH'
        && exists $stream_settings->{sockopt}{dialerProxy}) {
        $dialer_tag = delete $stream_settings->{sockopt}{dialerProxy};
        delete $stream_settings->{sockopt}
            unless keys %{$stream_settings->{sockopt}};
    }
    my $dialer_signature;
    if (defined $dialer_tag) {
        $dialer_signature = _outbound_signature_for_tag(
            $by_tag,
            $dialer_tag,
            $cache,
            $active,
        );
    }
    my $signature = $JSON->encode({
        config => $config,
        dialer => $dialer_signature,
    });
    delete $active->{$tag};
    $cache->{$tag} = $signature;
    return $signature;
}

sub _allocate_final_outbound_tag {
    my ($used_tags, $role_prefix, $base) = @_;
    my $tag_prefix = "rdsl_${role_prefix}__";
    my $tag = $tag_prefix . $base;
    my $suffix = 2;
    while (exists $used_tags->{$tag}) {
        $tag = $tag_prefix . $base . '_' . $suffix;
        $suffix++;
    }
    $used_tags->{$tag} = 1;
    return $tag;
}

sub _rebuild_balancer_selectors {
    my ($state) = @_;
    my $final_roles = $state->{final_outbound_roles};
    my %observatory_prefixes;

    for my $balancer (@{$state->{balancers}}) {
        my $candidate_role = $state->{balancer_candidate_roles}{$balancer->{tag}};
        die "Route::DSL: internal compiler error: missing candidate role for balancer '$balancer->{tag}'\n"
            unless defined $candidate_role;

        my %selector_prefixes;
        for my $tag (keys %$final_roles) {
            my $roles = $final_roles->{$tag};
            next unless $roles->{$candidate_role};
            my @sorted_roles = sort keys %$roles;
            my @prefix_roles;
            for my $role (@sorted_roles) {
                push @prefix_roles, $role;
                last if $role eq $candidate_role;
            }
            die "Route::DSL: internal compiler error: candidate role '$candidate_role' not found in roles for '$tag'\n"
                unless @prefix_roles && $prefix_roles[-1] eq $candidate_role;
            $selector_prefixes{'rdsl_' . join('_', @prefix_roles) . '_'} = 1;
        }

        die "Route::DSL: internal compiler error: balancer '$balancer->{tag}' has no candidate outbounds\n"
            unless keys %selector_prefixes;
        my @selectors = sort keys %selector_prefixes;
        $balancer->{selector} = \@selectors;
        $observatory_prefixes{$_} = 1 for @selectors;
    }

    $state->{observatory_prefixes} = [ sort keys %observatory_prefixes ];
}

sub _simplify_outbounds {
    my ($state, $records) = @_;
    my %by_tag = map { $_->{tag} => $_ } @{$state->{outbounds}};
    my (%signature_cache, %signature_groups, @signature_order);

    for my $outbound (@{$state->{outbounds}}) {
        my $tag = $outbound->{tag};
        my $signature = _outbound_signature_for_tag(
            \%by_tag,
            $tag,
            \%signature_cache,
            {},
        );
        if (!exists $signature_groups{$signature}) {
            $signature_groups{$signature} = {
                tags      => [],
                outbounds => [],
            };
            push @signature_order, $signature;
        }
        push @{$signature_groups{$signature}{tags}}, $tag;
        push @{$signature_groups{$signature}{outbounds}}, $outbound;
    }

    my %used_tags = map { $_->{tag} => 1 } @{$state->{balancers}};
    my %tag_map;
    my %final_roles;
    my @final_entries;
    for my $signature (@signature_order) {
        my $group = $signature_groups{$signature};
        my %roles;
        my @bases;
        for my $tag (@{$group->{tags}}) {
            my $metadata = $state->{outbound_metadata}{$tag};
            die "Route::DSL: internal compiler error: outbound metadata missing for '$tag'\n"
                unless defined $metadata;
            $roles{$_} = 1 for keys %{$metadata->{roles}};
            push @bases, $metadata->{base};
        }
        my @sorted_roles = sort keys %roles;
        my ($base) = sort @bases;
        my $new_tag = _allocate_final_outbound_tag(
            \%used_tags,
            join('_', @sorted_roles),
            $base,
        );
        $tag_map{$_} = $new_tag for @{$group->{tags}};
        $final_roles{$new_tag} = \%roles;
        push @final_entries, {
            source  => $group->{outbounds}[0],
            new_tag => $new_tag,
        };
    }

    my @new_outbounds;
    for my $entry (@final_entries) {
        my $outbound = deep_copy($entry->{source});
        $outbound->{tag} = $entry->{new_tag};
        my $stream_settings = $outbound->{streamSettings};
        if (ref($stream_settings) eq 'HASH'
            && ref($stream_settings->{sockopt}) eq 'HASH'
            && defined($stream_settings->{sockopt}{dialerProxy})) {
            my $old_dialer = $stream_settings->{sockopt}{dialerProxy};
            die "Route::DSL: internal compiler error: dialerProxy target '$old_dialer' not found during simplification\n"
                unless exists $tag_map{$old_dialer};
            $stream_settings->{sockopt}{dialerProxy} = $tag_map{$old_dialer};
        }
        push @new_outbounds, $outbound;
    }

    for my $record (@$records) {
        next unless $record->{target_kind} eq 'outboundTag';
        my $old_tag = $record->{target_tag};
        die "Route::DSL: internal compiler error: rule target '$old_tag' not found during simplification\n"
            unless exists $tag_map{$old_tag};
        $record->{target_tag} = $tag_map{$old_tag};
    }

    for my $balancer (@{$state->{balancers}}) {
        my $old_fallback = $balancer->{fallbackTag};
        die "Route::DSL: internal compiler error: fallback target '$old_fallback' not found during simplification\n"
            unless exists $tag_map{$old_fallback};
        $balancer->{fallbackTag} = $tag_map{$old_fallback};
    }

    $state->{outbounds} = \@new_outbounds;
    $state->{final_outbound_roles} = \%final_roles;
    _rebuild_balancer_selectors($state);
}

sub _move_outbound_to_front {
    my ($outbounds, $target_tag) = @_;
    for my $index (0 .. $#$outbounds) {
        next unless $outbounds->[$index]{tag} eq $target_tag;
        return if $index == 0;
        my ($outbound) = splice(@$outbounds, $index, 1);
        unshift @$outbounds, $outbound;
        return;
    }
    die "Route::DSL: internal compiler error: default outbound '$target_tag' not found\n";
}

sub compile {
    die "Route::DSL: compile expects a route\n"
        unless @_ >= 1 && is_route($_[0]);
    my $route = shift;
    my @arguments = @_;

    my %options;
    if (@arguments == 1 && ref($arguments[0]) eq 'HASH') {
        %options = %{$arguments[0]};
    } else {
        die "Route::DSL: compile options must be key/value pairs or a single hash reference\n"
            if @arguments % 2;
        %options = @arguments;
    }
    for my $key (sort keys %options) {
        die "Route::DSL: unknown compile option '$key'\n"
            unless $key eq 'base' || $key eq 'domainStrategy' || $key eq 'observatory';
    }

    my $domain_strategy = 'IPOnDemand';
    if (exists $options{domainStrategy}) {
        my $value = $options{domainStrategy};
        die "Route::DSL: compile option domainStrategy must be AsIs, IPIfNonMatch, or IPOnDemand\n"
            unless defined($value) && !ref($value);
        my $lowercase = lc $value;
        die "Route::DSL: compile option domainStrategy must be AsIs, IPIfNonMatch, or IPOnDemand\n"
            unless exists $DOMAIN_STRATEGIES{$lowercase};
        $domain_strategy = $DOMAIN_STRATEGIES{$lowercase};
    }

    my $base_config;
    if (exists $options{base}) {
        die "Route::DSL: compile option base must be a hash reference\n"
            unless ref($options{base}) eq 'HASH';
        for my $conflicting_key (qw(outbounds routing observatory burstObservatory)) {
            die "Route::DSL: base config must not contain '$conflicting_key'; compile owns routing-related keys\n"
                if exists $options{base}{$conflicting_key};
        }
        $base_config = deep_copy($options{base});
    }

    my %observatory_options;
    if (exists $options{observatory}) {
        die "Route::DSL: compile option observatory must be a hash reference\n"
            unless ref($options{observatory}) eq 'HASH';
        for my $key (sort keys %{$options{observatory}}) {
            die "Route::DSL: unknown observatory option '$key'; supported keys are probeURL, probeInterval, enableConcurrency\n"
                unless $key eq 'probeURL'
                    || $key eq 'probeInterval'
                    || $key eq 'enableConcurrency';
        }
        %observatory_options = %{$options{observatory}};
    }
    my $observatory_probe_url = _nonempty_string_option(
        \%observatory_options,
        'probeURL',
        'https://www.google.com/generate_204',
        'observatory.probeURL',
    );
    my $observatory_probe_interval = _nonempty_string_option(
        \%observatory_options,
        'probeInterval',
        '10s',
        'observatory.probeInterval',
    );
    my $observatory_enable_concurrency = exists $observatory_options{enableConcurrency}
        ? _to_json_boolean(
            $observatory_options{enableConcurrency},
            'observatory.enableConcurrency',
        )
        : JSON::PP::true();

    my $state = {
        outbounds               => [],
        balancers               => [],
        used_tags               => {},
        observatory_prefixes    => [],
        next_balancer_id        => 1,
        pool_balancer_cache     => {},
        route_outbound_cache    => {},
        outbound_metadata       => {},
        balancer_candidate_roles => {},
        final_outbound_roles    => {},
    };

    my $normalized_route = _normalize_route($route, {}, {});
    my @records = _compile_normalized_node($state, $normalized_route);
    die "Route::DSL: route has no alternatives\n" unless @records;
    _simplify_outbounds($state, \@records);

    my $catch_all_index;
    for my $index (0 .. $#records) {
        if (condition_is_catch_all($records[$index]{condition})) {
            $catch_all_index = $index unless defined $catch_all_index;
        }
    }
    die "Route::DSL: route does not cover all traffic; add a connect_default branch\n"
        unless defined $catch_all_index;
    warn "Route::DSL: rule after catch-all condition is unreachable\n"
        if $catch_all_index < $#records;

    my $catch_all_record = $records[$catch_all_index];
    my $default_outbound_tag;
    if ($catch_all_record->{target_kind} eq 'outboundTag') {
        $default_outbound_tag = $catch_all_record->{target_tag};
    } else {
        my ($balancer) = grep {
            $_->{tag} eq $catch_all_record->{target_tag}
        } @{$state->{balancers}};
        die "Route::DSL: internal compiler error: balancer '$catch_all_record->{target_tag}' not found\n"
            unless defined $balancer;
        $default_outbound_tag = $balancer->{fallbackTag};
    }
    _move_outbound_to_front($state->{outbounds}, $default_outbound_tag);

    my @rules;
    for my $record (@records) {
        my %rule = (
            type => 'field',
            %{ condition_to_rule_fields($record->{condition}) },
        );
        $rule{$record->{target_kind}} = $record->{target_tag};
        push @rules, \%rule;
    }

    my %result = (
        outbounds => $state->{outbounds},
        routing   => {
            domainStrategy => $domain_strategy,
            rules          => \@rules,
        },
    );
    if (@{$state->{balancers}}) {
        $result{routing}{balancers} = $state->{balancers};
        $result{observatory} = {
            subjectSelector   => [ @{$state->{observatory_prefixes}} ],
            probeURL          => $observatory_probe_url,
            probeInterval     => $observatory_probe_interval,
            enableConcurrency => $observatory_enable_concurrency,
        };
    }

    if ($base_config) {
        $base_config->{outbounds} = $result{outbounds};
        $base_config->{routing} = $result{routing};
        $base_config->{observatory} = $result{observatory}
            if exists $result{observatory};
        return $base_config;
    }
    return \%result;
}

1;
