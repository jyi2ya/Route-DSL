# 路由配置 DSL

这个项目提供一个 Perl DSL，用来生成某个软件的代理路由配置。某个软件的路由配置是一张扁平的首个命中列表，链式代理要在出站内部引用另一个标签，负载均衡又把规则、候选前缀、探测配置和失败回退分散在多个位置。手写配置时，条件层叠、代理链复用、候选池探测和失败回退很难一起看清。现有的不少配置生成方案仍然是对着 JSON 字段一对一输出，缺少能够组合路由和出站关系的中间表达。

这个项目让 Perl 脚本直接描述代理链、负载均衡池和按条件层叠的路由，再由 `compile` 统一展开成目标软件需要的出站、路由规则、负载均衡器与探测配置。输入的 Perl 表达式可以嵌套复用，编译过程不修改输入数据，`to_json` 负责序列化成稳定的 JSON 文本。

## 示例

仓库中的 `config.pl` 是一个可以直接运行的完整示例：

```bash
perl config.pl > config.json
```

示例覆盖了 DSL 的核心用法：

- 用 `connect_through` 组合多跳链路，编译器自动生成中转节点的关联字段。
- 用 `select_least_ping` 声明候选池并显式指定 `fallback`，候选池可以嵌套复用。
- 用嵌套路由和 `fallthrough` 语义组合入站条件、例外规则和默认分支。
- 用 `domains`、`ips`、`geosite`、`geoip`、`conditions` 构造条件。
- 用 `merge_ordered` 表达优先级，用 `merge_unordered` 自动合并同目标的直接叶规则。
- 编译时合并结构相同或承担多个角色的出站，避免重复配置和标签冲突。

## 用法

```perl
use Route::DSL qw(
    connect_through select_least_ping connect_if connect_default
    merge_ordered merge_unordered compile
    conditions domains ips geosite geoip to_json true
);

my $direct = { tag => 'direct', protocol => 'freedom', settings => {} };
my $block  = { tag => 'block',  protocol => 'blackhole', settings => {} };
my $relay  = {
    tag      => 'relay',
    protocol => 'socks',
    settings => { servers => [ { address => 'relay.example', port => 1080 } ] },
};
my $exit = {
    tag      => 'exit',
    protocol => 'socks',
    settings => { servers => [ { address => 'exit.example', port => 1080 } ] },
};

my $pool = select_least_ping(
    connect_through($relay, $exit),
    $exit,
    fallback => $direct,
);

my $route = merge_ordered(
    connect_if(domains(geosite('category-ads-all')), $block),
    connect_if(conditions(
        domains('internal.example'),
        ips('10.0.0.0/8', geoip('private')),
    ), $direct),
    connect_default($pool),
);

print to_json(compile($route));
```

## API

- 原始出站接受目标软件的出站哈希引用。`compile` 会深拷贝输入，不修改原始出站、条件哈希或 `base` 配置。原始出站不能带旧格式的 `proxySettings`，也不能已经带非空的 `streamSettings.sockopt.dialerProxy`，否则编译报错。
- `domains(...)`、`ips(...)`、`geosite(...)`、`geoip(...)` 用于构造路由条件。`geosite('cn')` 和 `geoip('private')` 分别生成对应的 GeoData 条目；`domains(...)` 返回条件片段，未带前缀的裸字符串按 `domain:` 子域名匹配处理，也接受目标软件已有的域名字段前缀；`ips(...)` 返回条件片段，接受 IP、CIDR 或反选条目。需要同时限制多个条件字段时用 `conditions(...)` 合并片段，例如 `conditions(domains(...), ips(...))`。
- `connect_through($relay, $target)` 把 `$relay` 放在链路前段，返回一个具体出站表达式。可以嵌套调用形成多跳链。参数必须是原始出站或另一条链。
- `select_least_ping(@candidates, fallback => $outbound)` 生成一个 `leastPing` 负载均衡池，规则引用负载均衡器，`fallbackTag` 指向显式 fallback。没有提供 `fallback` 时直接报错，调用方根据场景选择失败放行或失败阻断目标。候选可以是具体出站、链或另一个负载均衡池；嵌套池的候选会递归展开到外层池。fallback 必须是具体出站或链，不能是另一个负载均衡池。
- `connect_if($rules, $target)` 生成条件分支。`$rules` 可以是由 `domains(...)`、`ips(...)` 或 `conditions(...)` 构造的条件哈希或条件哈希数组；`$target` 可以是出站、链、负载均衡池，也可以是另一条 route。嵌套 route 遵循 fallthrough 语义：内层规则没有命中时继续执行外层后续分支。条件哈希还支持 `inboundTags`、`sourceIPs`、`localIPs`、`users`、`protocols`、`port`、`sourcePort`、`localPort`、`network`、`vlessRoute`、`attrs`、`process`、`localOS` 等字段，目标软件原生的单数键名也可作为别名。`network => 'tcp,udp'` 视为不限制网络。
- `conditions(...)` 按字段合并多个条件片段，要求每个片段都是条件哈希，重复字段会报错，合并后的关系是逻辑与。
- `connect_default($target)` 生成无条件的兜底分支。顶层路由必须覆盖所有流量，即必须包含 `connect_default` 或等价的空条件分支，否则 `compile` 报错。兜底分支之后仍有规则时编译会告警。
- `merge_ordered(@routes)` 按参数顺序层叠路由，越靠前的分支优先级越高。父节点为 ordered 时，子 ordered 合并会被提升展开。
- `merge_unordered(@routes)` 把直接叶规则作为可重排、可去重、可合并的集合处理。嵌套的 merge 子节点保持内部结构，只作为整体调整顺序，不会被拆开或与相邻层的叶规则重新组合；父节点为 unordered 时，子 unordered 合并会被提升展开。无序分支中的规则不应让重叠条件指向不同目标；需要明确优先级时使用 `merge_ordered`。两种合并可以任意嵌套，例如：
  ```perl
  my $route = merge_ordered(
      merge_unordered($zone_a_rules, $zone_b_rules),
      merge_unordered($blocked_rules, $mapped_rules),
      connect_default($block),
  );
  ```
  第一个无序组整体排在第二个无序组之前，组内直接叶规则可以自由组合。`merge_unordered` 的直接叶规则中存在无条件的 `connect_default` 时，该规则会排在最后。
- `compile($route, %options)` 返回新的配置哈希，包含 `outbounds`、`routing`，存在负载均衡池时还包含 `observatory`。选项支持：
  - `base => $hashref`：合并进完整配置模板，模板保留自身键，但不能包含 `outbounds`、`routing`、`observatory`、`burstObservatory`，这些键归编译器管理。
  - `domainStrategy => 'IPOnDemand'`：取值为 `AsIs`、`IPIfNonMatch`、`IPOnDemand`，默认 `IPOnDemand`。
  - `observatory => $hashref`：支持 `probeURL`、`probeInterval`、`enableConcurrency`，默认探测地址是 `https://www.google.com/generate_204`，间隔 `10s`，并发开启。`enableConcurrency` 接受 JSON 布尔值或 Perl 的 0/1。
- 编译器按出站的实际配置合并相同出站，并在合并后把承担的功能按字典序拼进标签，例如中转节点同时作为路由目标时得到 `rdsl_hop_out__relay`，均衡器候选同时作为 fallback 时得到 `rdsl_lb1_out__exit`。均衡器 selector 和 observatory 的 `subjectSelector` 由合并后的候选标签推导。
- `to_json($data)` 使用排序键输出带缩进的稳定 JSON，`true()` 生成目标软件布尔字段需要的 JSON true。

## 限制

- 嵌套路由把内外层条件按逻辑与合并。不同维度直接合并，`network`、`inboundTags`、`protocols` 做集合求交；其它维度如果内外层同时限制且取值不同，编译期直接报错，避免生成语义错误的规则。取值相同时允许通过。
- `leastPing` 的候选出站必须能被顶层 `observatory` 的 `subjectSelector` 覆盖。目标软件顶层只有一个 observatory 配置，因此多个负载均衡池共用同一套 `probeURL`、`probeInterval` 和并发设置。字段名使用目标软件实际读取的 `probeURL`；写成 `probeUrl` 不会生效。
- `connect_through` 的 relay 和 target，以及 `select_least_ping` 的 fallback，都必须引用具体出站或链，不能引用负载均衡池，因为目标软件的 `dialerProxy` 和 `fallbackTag` 只接受具体 outbound tag。`select_least_ping` 的候选可以是另一个池，编译时递归展开它的候选；leastPing 从所有候选中选最低延迟，展开与原选择等价，内层池自己的 fallback 不会提升到外层。
- 同目标规则只在条件维度一致且只相差一个可合并列表维度时合并。`merge_ordered` 保持规则顺序，只合并相邻直接叶规则；`merge_unordered` 在直接叶规则之间跨位置合并，嵌套 merge 子块保持内部顺序且不拆分。`ip`、`sourceIP`、`localIP` 列表包含 `!` 反选条目时不合并，避免破坏反选语义。

## 测试

```bash
prove -v t/*.t
```

项目只依赖 Perl 核心模块，包括 `JSON::PP`、`Exporter` 和 `Scalar::Util`。
