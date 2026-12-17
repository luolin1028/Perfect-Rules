const main = (config) => {

  // ================================================================
  // FlClash / Mihomo Perfect-Rules Plus v1.0
  //
  // Enhanced build: adds Ads / Disney / Crypto / Software /
  // Steam download rule providers on top of the original script.
  //
  // Architecture:
  //
  //   Airport Subscription
  //          ↓
  //   Preserve Airport Basic Groups
  //          ↓
  //   Dynamic Region Groups
  //          ↓
  //   Perfect-Rules Service Groups
  //          ↓
  //   Remote Rule Providers
  //
  // ================================================================


  // ================================================================
  // 1. Basic configuration
  // ================================================================

  config["mixed-port"] = 7890;

  config["mode"] = "rule";

  config["unified-delay"] = true;

  config["tcp-concurrent"] = true;

  config["log-level"] = "error";

  // Disable IPv6 to prevent IPv4 / IPv6 exit mismatch.
  config["ipv6"] = false;

  config["allow-lan"] = false;

  config["find-process-mode"] = "always";

  config["keep-alive-interval"] = 30;

  config["keep-alive-idle"] = 30;

  config["disable-keep-alive"] = false;


  // ================================================================
  // 2. Profile
  // ================================================================

  config["profile"] = {
    "store-selected": true,
    "store-fake-ip": true
  };


  // ================================================================
  // 3. DNS
  // ================================================================

  config["dns"] = {

    "enable": true,

    "listen": "127.0.0.1:1053",

    "prefer-h3": false,

    "respect-rules": true,

    "ipv6": false,

    "enhanced-mode": "fake-ip",

    "fake-ip-range": "198.19.0.1/16",

    "fake-ip-filter": [
      "+.lan",
      "+.local",
      "+.localhost",
      "+.home.arpa",

      "time.*.com",
      "time.*.gov",
      "pool.ntp.org",

      "+.push.apple.com",

      "mesu.apple.com",
      "swscan.apple.com",

      "captive.apple.com",

      "connectivitycheck.gstatic.com",

      "connectivitycheck.android.com",

      "+.msftconnecttest.com",

      "+.msftncsi.com",

      "stun.*.*",
      "stun.*.*.*",

      // Melon Ticket must resolve real IPs and go DIRECT (proxy IPs 403)
      "+.melon.com",
      "+.melon.co.kr",
      "+.kakaoent.com",
      "+.inicis.com"
    ],

    "default-nameserver": [
      "223.5.5.5",
      "119.29.29.29"
    ],

    "nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],

    "nameserver-policy": {

      "geosite:cn": [
        "https://dns.alidns.com/dns-query",
        "https://doh.pub/dns-query"
      ],

      "geosite:geolocation-!cn": [
        "https://cloudflare-dns.com/dns-query",
        "https://dns.google/dns-query"
      ]

    },

    "proxy-server-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ],

    "direct-nameserver": [
      "https://dns.alidns.com/dns-query",
      "https://doh.pub/dns-query"
    ]

  };


  // ================================================================
  // 4. TUN
  // ================================================================

  config["tun"] = {

    "enable": true,

    "device": "FlClash",

    "stack": "gvisor",

    "dns-hijack": [
      "0.0.0.0:53"
    ],

    "auto-route": true,

    "auto-detect-interface": true,

    "strict-route": true,

    "mtu": 1280,

    "inet4-address": [
      "172.19.0.1/30"
    ],

    // Hoody 节点入口 IP (198.18.112.90/92) 曾落在 fake-ip 段里
    // (198.18.0.1/16), TUN 会把去往入口的 TCP 吸走导致 dial i/o
    // timeout; fake-ip-range 已改到 198.19.0.1/16, 这里再把该段排除出
    // TUN 作双保险, 让手机直接走物理网卡连入口。
    "route-exclude-address": [
      "198.18.112.0/24"
    ],

    "auto-redirect": false,

    "disable-icmp-forwarding": true

  };


  // ================================================================
  // 5. Sniffer
  // ================================================================

  config["sniffer"] = {

    "enable": true,

    "parse-pure-ip": true,

    "force-dns-mapping": true,

    "override-destination": true,

    "sniff": {

      "HTTP": {
        "ports": [
          80,
          "8080-8880"
        ]
      },

      "TLS": {
        "ports": [
          443,
          8443
        ]
      },

      "QUIC": {
        "ports": [
          443,
          8443
        ]
      }

    },

    "skip-domain": [
      "+.push.apple.com",
      "+.mijia.cloud"
    ]

  };


  // ================================================================
  // 6. NTP
  // ================================================================

  config["ntp"] = {

    "enable": true,

    "write-to-system": false,

    "server": "time.apple.com",

    "port": 123,

    // NOTE: interval unit is minutes, not seconds (30 = every 30 min).
    "interval": 30

  };


  // ================================================================
  // 7. Original airport proxies
  // ================================================================

  const originalProxies = Array.isArray(config["proxies"])
    ? config["proxies"]
    : [];

  // Airports often expose "剩余流量 / 套餐到期 / 官网" as fake proxies.
  // They are not real nodes and must never enter URL-Test or region groups.
  const junkNodePatterns = [

    /剩余流量/,
    /流量重置/,
    /套餐/,
    /到期/,
    /官网/,
    /订阅/,
    /客服/,

    /\b(?:traffic|expire[ds]?|subscription|reset|official|website)(?=\s|$)/i

  ];

  function isJunkNode(name) {

    if (!name) {
      return false;
    }

    const text = String(name);

    for (let i = 0; i < junkNodePatterns.length; i++) {

      if (junkNodePatterns[i].test(text)) {
        return true;
      }

    }

    return false;

  }

  const proxyNames = [];

  const junkProxyNames = new Set();

  originalProxies.forEach((proxy) => {

    if (!proxy || !proxy.name) {
      return;
    }

    if (isJunkNode(proxy.name)) {

      junkProxyNames.add(proxy.name);

      return;

    }

    proxyNames.push(proxy.name);

  });


  const proxyNameSet = new Set(proxyNames);


  // Drop fake entries from the proxy list itself,
  // not just from groups, so they never appear in the final config.
  config["proxies"] = originalProxies.filter((proxy) => {

    return (
      proxy &&
      proxy.name &&
      !junkProxyNames.has(proxy.name)
    );

  });


  // ================================================================
  // 8. Original airport proxy groups
  // ================================================================

  const originalGroups = Array.isArray(config["proxy-groups"])
    ? config["proxy-groups"]
    : [];


  const originalGroupNames = new Set(
    originalGroups
      .filter((g) => g && g.name)
      .map((g) => g.name)
  );


  const configuredProviderNames = new Set(
    config["proxy-providers"] &&
    typeof config["proxy-providers"] === "object" &&
    !Array.isArray(config["proxy-providers"])
      ? Object.keys(config["proxy-providers"])
      : []
  );


  // Validate provider names used by a group.
  // null  = no "use"
  // true  = at least one real provider remains (invalid entries removed)
  // false = "use" exists but no real provider -> do not keep this group
  function normalizeProviderUse(group) {

    if (!group || !Object.prototype.hasOwnProperty.call(group, "use")) {
      return null;
    }

    if (!Array.isArray(group.use)) {
      return false;
    }


    const seen = new Set();

    const validUse = [];

    group.use.forEach((name) => {

      if (
        typeof name === "string" &&
        configuredProviderNames.has(name) &&
        !seen.has(name)
      ) {

        seen.add(name);

        validUse.push(name);

      }

    });


    if (validUse.length > 0) {

      group.use = validUse;

      return true;

    }


    return false;

  }


  function isIncludeAllGroup(group) {

    return !!group && group["include-all"] === true;

  }


  // ================================================================
  // 9. Perfect-Rules icon CDN
  // ================================================================

  const iconBaseURL =
    "https://cdn.jsdelivr.net/gh/luolin1028/Perfect-Rules@main/Clash/icons/";


  const groupIcons = {

    "一键代理": "Proxy.png",

    "国内直连": "China.png",

    "AI": "AI.png",

    "YouTube": "YouTube.png",

    "Google": "Google.png",

    "GitHub": "GitHub.png",

    "网络检测": "Network-test.png",

    "Netflix": "Netflix.png",

    "Disney": "Other.png",

    "Crypto": "Other.png",

    "软件分流": "Other.png",

    "Spotify": "Spotify.png",

    "Steam": "Steam.png",

    "Telegram": "Telegram.png",

    "TikTok": "TikTok.png",

    "X": "Other.png",

    "Apple": "Apple.png",

    "Microsoft": "Microsoft.png",

    "香港": "Hong_Kong.png",

    "台湾": "Taiwan.png",

    "日本": "Japan.png",

    "新加坡": "Singapore.png",

    "韩国": "Korea.png",

    "美国": "United_States.png",

    "加拿大": "Other.png",

    "英国": "Other.png",

    "其他地区": "Other.png"

  };


  function getGroupIcon(name) {

    if (!groupIcons[name]) {
      return undefined;
    }

    return iconBaseURL + groupIcons[name];

  }


  // ================================================================
  // 10. Managed groups
  // ================================================================

  const managedGroups = {

    "一键代理": true,

    "国内直连": true,

    "AI": true,

    "YouTube": true,

    "Google": true,

    "GitHub": true,

    "网络检测": true,

    "Netflix": true,

    "Disney": true,

    "Crypto": true,

    "软件分流": true,

    "Spotify": true,

    "Steam": true,

    "Telegram": true,

    "TikTok": true,

    "X": true,

    "Apple": true,

    "Microsoft": true,

    "香港": true,

    "台湾": true,

    "日本": true,

    "新加坡": true,

    "韩国": true,

    "美国": true,

    "加拿大": true,

    "英国": true,

    "其他地区": true

  };


  // ================================================================
  // 11. Built-in targets
  // ================================================================

  const builtinTargets = Object.assign(Object.create(null), {

    "DIRECT": true,

    "REJECT": true,

    "REJECT-DROP": true,

    "PASS": true,

    "COMPATIBLE": true,

    "GLOBAL": true

  });


  // ================================================================
  // 12. Business group detection
  // ================================================================

  function isBusinessGroupName(name) {

    if (!name) {
      return false;
    }

    const text = String(name);

    const patterns = [

      /\bai\b/i,
      /openai/i,
      /chatgpt/i,
      /claude/i,
      /gemini/i,

      /netflix/i,
      /disney/i,
      /disney\+/i,

      /youtube/i,
      /google/i,
      /github/i,

      /spotify/i,
      /steam/i,
      /tiktok/i,
      /telegram/i,

      /twitter/i,
      /x\.com/i,
      /facebook/i,
      /instagram/i,

      /流媒体/i,
      /媒体/i,
      /影音/i,
      /视频/i,

      /游戏/i,
      /游戏专用/i,

      /机场专用/i,
      /节点分流/i

    ];

    for (let i = 0; i < patterns.length; i++) {

      if (patterns[i].test(text)) {
        return true;
      }

    }

    return false;

  }


  // ================================================================
  // 13. Auto-select detection
  // ================================================================

  function isAutoSelectGroup(name) {

    if (!name) {
      return false;
    }

    return (

      /自动选择/i.test(name) ||

      /auto[\s_-]*select/i.test(name) ||

      /auto[\s_-]*test/i.test(name) ||

      /测速/i.test(name)

    );

  }


  // ================================================================
  // 14. Failover detection
  // ================================================================

  function isFailoverGroup(name) {

    if (!name) {
      return false;
    }

    return (

      /故障转移/i.test(name) ||

      /failover/i.test(name) ||

      /fallback/i.test(name)

    );

  }


  // ================================================================
  // 15. All-node detection
  // ================================================================

  function isAllNodeName(name) {

    if (!name) {
      return false;
    }

    return (

      /全部节点/i.test(name) ||

      /所有节点/i.test(name) ||

      /全部/i.test(name) ||

      /all[\s_-]*nodes?/i.test(name) ||

      /all[\s_-]*proxies?/i.test(name)

    );

  }


  function getProxyComposition(group) {

    const result = {

      total: 0,

      actualNodes: 0,

      groups: 0,

      builtin: 0,

      unknown: 0

    };


    if (
      !group ||
      !Array.isArray(group.proxies)
    ) {

      return result;

    }


    result.total = group.proxies.length;


    group.proxies.forEach((item) => {

      if (!item) {
        return;
      }


      // Actual proxy node

      if (proxyNameSet.has(item)) {

        result.actualNodes++;

        return;

      }


      // Built-in target

      if (builtinTargets[item]) {

        result.builtin++;

        return;

      }


      // Another proxy group

      const referencedGroup = originalGroupNames.has(item);


      if (referencedGroup) {

        result.groups++;

        return;

      }


      result.unknown++;

    });


    return result;

  }


  function isAllNodesGroup(group) {

    if (!group || !group.name) {
      return false;
    }

    const name = String(group.name);


    // Business groups are never treated as all-node groups

    if (isBusinessGroupName(name)) {
      return false;
    }


    // Explicit all-node name

    if (isAllNodeName(name)) {
      return true;
    }


    const composition =
      getProxyComposition(group);


    if (composition.total === 0) {
      return false;
    }


    // At least two actual nodes

    if (composition.actualNodes < 2) {
      return false;
    }


    // Actual nodes must represent a meaningful portion

    const ratio =
      composition.actualNodes /
      composition.total;


    if (ratio < 0.3) {
      return false;
    }


    // Groups containing other groups

    if (composition.groups > 0) {

      if (composition.actualNodes >= 5) {
        return true;
      }

      return false;

    }


    return true;

  }


  // ================================================================
  // 16. Remote Rule Provider base URL
  // ================================================================

  const ruleBaseURL =
    "https://cdn.jsdelivr.net/gh/luolin1028/Perfect-Rules@main/Clash/rules/";


  // ================================================================
  // 17. Rule Provider factory
  // ================================================================

  function createRuleProvider(filename) {

    return {

      "type": "http",

      "behavior": "classical",

      "format": "yaml",

      "url": ruleBaseURL + filename,

      "path": "./rules/" + filename,

      "interval": 86400

    };

  }


  // ================================================================
  // 18. Remote Rule Providers
  // ================================================================

  config["rule-providers"] = {

    "Ads":
      createRuleProvider("ads.yaml"),

    "AI":
      createRuleProvider("ai.yaml"),

    "YouTube":
      createRuleProvider("youtube.yaml"),

    "Google":
      createRuleProvider("google.yaml"),

    "GitHub":
      createRuleProvider("github.yaml"),

    "Netflix":
      createRuleProvider("netflix.yaml"),

    "Disney":
      createRuleProvider("disney.yaml"),

    "Crypto":
      createRuleProvider("crypto.yaml"),

    "Spotify":
      createRuleProvider("spotify.yaml"),

    "Steam":
      createRuleProvider("steam.yaml"),

    "SteamDownload":
      createRuleProvider("Steam_Download.yaml"),

    "Software":
      createRuleProvider("software.yaml"),

    "Telegram":
      createRuleProvider("telegram.yaml"),

    "TikTok":
      createRuleProvider("tiktok.yaml"),

    "Apple":
      createRuleProvider("apple.yaml"),

    "Microsoft":
      createRuleProvider("microsoft.yaml"),

    "NetworkTest":
      createRuleProvider("network-test.yaml")

  };


  // ================================================================
  // 19. Region detection
  // ================================================================

  // Region abbreviations use (?:\b|_) instead of plain \b: in JS
  // regex _ counts as a word character, so \b never matches before
  // a code that follows an underscore (e.g. VIP_HK_01).
  const regionPatterns = {

    "香港": [

      /🇭🇰/,
      /香港/,
      /(?:\b|_)HK(?![a-z])/i,
      /(?:\b|_)HK\d+/i,
      /(?:\b|_)HKG(?![a-z])/i,
      /Hong\s*Kong/i,

    ],


    "台湾": [

      /🇹🇼/,
      /台湾/,
      /台灣/,
      /(?:\b|_)TW(?![a-z])/i,
      /(?:\b|_)TW\d+/i,
      /(?:\b|_)TPE(?![a-z])/i,
      /(?:\b|_)KHH(?![a-z])/i,
      /(?:\b|_)TSA(?![a-z])/i,
      /Taiwan/i,
      /Taipei/i,
      /台北/,
      /新北/,
      /桃园/,
      /桃園/,
      /台中/,
      /台南/,
      /高雄/,

    ],


    "日本": [

      /🇯🇵/,
      /日本/,
      /(?:\b|_)JP(?![a-z])/i,
      /(?:\b|_)JP\d+/i,
      /(?:\b|_)JPN(?![a-z])/i,
      /(?:\b|_)NRT(?![a-z])/i,
      /(?:\b|_)HND(?![a-z])/i,
      /(?:\b|_)KIX(?![a-z])/i,
      /(?:\b|_)CTS(?![a-z])/i,
      /(?:\b|_)FUK(?![a-z])/i,
      /(?:\b|_)NGO(?![a-z])/i,
      /(?:\b|_)OKA(?![a-z])/i,
      /Japan/i,
      /Tokyo/i,
      /Osaka/i,
      /东京/,
      /東京/,
      /大阪/,
      /名古屋/,
      /埼玉/,
      /福冈/,
      /福岡/,
      /札幌/,
      /冲绳/,
      /沖繩/,

    ],


    "新加坡": [

      /🇸🇬/,
      /新加坡/,
      /狮城/,
      /獅城/,
      /(?:\b|_)SG(?![a-z])/i,
      /(?:\b|_)SG\d+/i,
      /(?:\b|_)SGP(?![a-z])/i,
      /(?:\b|_)SIN(?![a-z])/i,
      /(?:\b|_)XSP(?![a-z])/i,
      /Singapore/i,

    ],


    "韩国": [

      /🇰🇷/,
      /韩国/,
      /韓國/,
      /首尔/,
      /首爾/,
      /(?:\b|_)KR(?![a-z])/i,
      /(?:\b|_)KR\d+/i,
      /(?:\b|_)KOR(?![a-z])/i,
      /(?:\b|_)ICN(?![a-z])/i,
      /(?:\b|_)GMP(?![a-z])/i,
      /(?:\b|_)PUS(?![a-z])/i,
      /Korea/i,
      /Seoul/i,

    ],


    "美国": [

      /🇺🇸/,
      /美国/,
      /美國/,
      /美西/,
      /美东/,
      /美東/,
      /美中/,
      /美服/,
      /(?:\b|_)US(?![a-z])/i,
      /(?:\b|_)US\d+/i,
      /(?:\b|_)USA\d*\b/i,
      /(?:\b|_)LAX(?![a-z])/i,
      /(?:\b|_)SFO(?![a-z])/i,
      /(?:\b|_)SJC(?![a-z])/i,
      /(?:\b|_)JFK(?![a-z])/i,
      /(?:\b|_)SEA(?![a-z])/i,
      /(?:\b|_)ORD(?![a-z])/i,
      /(?:\b|_)DFW(?![a-z])/i,
      /(?:\b|_)IAD(?![a-z])/i,
      /(?:\b|_)EWR(?![a-z])/i,
      /United\s*States/i,
      /America/i,
      /Los\s*Angeles/i,
      /San\s*Jose/i,
      /New\s*York/i,
      /洛杉矶/,
      /洛杉磯/,
      /圣何塞/,
      /聖何塞/,
      /硅谷/,
      /矽谷/,
      /纽约/,
      /紐約/,
      /西雅图/,
      /西雅圖/,
      /芝加哥/,
      /达拉斯/,
      /達拉斯/,
      /迈阿密/,
      /邁阿密/,
      /波士顿/,
      /波士頓/,

    ],


    "加拿大": [

      /🇨🇦/,
      /加拿大/,
      /枫叶/,
      /楓葉/,
      /(?:\b|_)YYZ(?![a-z])/i,
      /(?:\b|_)YVR(?![a-z])/i,
      /(?:\b|_)YUL(?![a-z])/i,
      /Canada/i,
      /Toronto/i,
      /Vancouver/i,
      /Montreal/i,
      /多伦多/,
      /多倫多/,
      /温哥华/,
      /溫哥華/,
      /蒙特利尔/,
      /蒙特利爾/,

    ],


    "英国": [

      /🇬🇧/,
      /英国/,
      /英國/,
      /(?:\b|_)UK(?![a-z])/i,
      /(?:\b|_)UK\d+/i,
      /(?:\b|_)GB(?![a-z])/i,
      /(?:\b|_)GB\d+/i,
      /United\s*Kingdom/i,
      /England/i,
      /London/i,
      /Manchester/i,
      /(?:\b|_)LHR(?![a-z])/i,
      /(?:\b|_)LGW(?![a-z])/i,
      /伦敦/,
      /倫敦/,
      /曼彻斯特/,
      /曼徹斯特/,

    ],

    "其他地区": [

      /其他地区/,
      /其它地区/,

    ]

  };


  function matchRegion(proxyName) {

    const name = String(proxyName);


    for (const region in regionPatterns) {

      if (
        !Object.prototype.hasOwnProperty.call(
          regionPatterns,
          region
        )
      ) {
        continue;
      }


      const patterns =
        regionPatterns[region];


      for (let i = 0; i < patterns.length; i++) {

        if (patterns[i].test(name)) {
          return region;
        }

      }

    }


    return null;

  }


  function detectRegion(proxyName) {

    return matchRegion(proxyName) || "其他地区";

  }


  // ================================================================
  // 20. Build region node lists
  // ================================================================

  const regionNodes = {

    "香港": [],

    "台湾": [],

    "日本": [],

    "新加坡": [],

    "韩国": [],

    "美国": [],

    "加拿大": [],

    "英国": [],

    "其他地区": []

  };


  proxyNames.forEach((name) => {

    const region = detectRegion(name);

    regionNodes[region].push(name);

  });


  // ================================================================
  // 21. Region order
  // ================================================================

  const regionOrder = [

    "香港",

    "台湾",

    "日本",

    "新加坡",

    "韩国",

    "美国",

    "加拿大",

    "英国",

    "其他地区"

  ];


  // ================================================================
  // 22. Create region URL-Test groups
  // ================================================================

  const regionGroups = [];


  regionOrder.forEach((region) => {

    const nodes =
      regionNodes[region];


    if (
      !nodes ||
      nodes.length === 0
    ) {
      return;
    }


    const group = {

      "name": region,

      "type": "url-test",

      "proxies": nodes,

      "url":
        "https://www.gstatic.com/generate_204",

      "interval": 300,

      "timeout": 5000,

      "tolerance": 50,

      "lazy": true,

      "max-failed-times": 3,

      "expected-status": 204

    };


    const icon =
      getGroupIcon(region);


    if (icon) {
      group["icon"] = icon;
    }


    regionGroups.push(group);

  });


  const availableRegions =
    regionGroups.map((group) => {

      return group.name;

    });


  // ================================================================
  // 23. Preserve airport basic groups
  //
  // Runs after region detection so that region-scoped auto-select
  // groups (e.g. "香港自动选择") keep their own region scope instead
  // of being replaced by every node in the subscription.
  // ================================================================

  const preservedGroups = [];


  originalGroups.forEach((group) => {

    if (!group || !group.name) {
      return;
    }


    if (managedGroups[group.name]) {
      return;
    }


    const isBasic =

      isAutoSelectGroup(group.name) ||

      isFailoverGroup(group.name) ||

      isAllNodesGroup(group);


    if (!isBasic) {
      return;
    }


    const copied =
      JSON.parse(JSON.stringify(group));


    // Keep airport group visible.

    delete copied["hidden"];


    const providerUseState =
      normalizeProviderUse(copied);


    // A group whose "use" points at no existing provider must not be kept.
    if (providerUseState === false) {
      return;
    }


    const hasProviderUse =
      providerUseState === true;


    const hasIncludeAll =
      isIncludeAllGroup(copied);


    // Never keep fake "剩余流量 / 套餐到期" entries in a group.

    if (Array.isArray(copied.proxies)) {

      copied.proxies =
        copied.proxies.filter((item) => {

          return !junkProxyNames.has(item);

        });


      if (
        copied.proxies.length === 0 &&
        !hasProviderUse &&
        !hasIncludeAll &&
        !isAutoSelectGroup(copied.name)
      ) {
        return;
      }

    }


    if (isAutoSelectGroup(copied.name)) {

      const groupRegion =
        matchRegion(copied.name);


      if (groupRegion === null) {

        // Global auto-select: test every real node.

        if (!hasIncludeAll) {

          copied.type = "url-test";

          copied.proxies =
            proxyNames.slice();

          copied.url =
            "https://www.gstatic.com/generate_204";

          copied.interval = 300;

          copied.timeout = 5000;

          copied.tolerance = 50;

          copied.lazy = true;

          copied["max-failed-times"] = 3;

          copied["expected-status"] = 204;


          delete copied["disable-udp"];

          delete copied["strategy"];

        }

      } else if (
        !hasIncludeAll &&
        (
          copied.type === "url-test" ||
          copied.type === "load-balance"
        )
      ) {

        // Region-scoped auto-select: rebuild inside its own region.

        const nodes =
          regionNodes[groupRegion];


        if (nodes && nodes.length > 0) {

          copied.proxies =
            nodes.slice();

        }

      }

    }


    preservedGroups.push(copied);

  });


  const finalPreservedGroups =
    preservedGroups.filter((group) => {

      return (
        group &&
        group.name &&
        !managedGroups[group.name]
      );

    });


  // ================================================================
  // 24. Domestic Direct
  // ================================================================

  const domesticDirectGroup = {

    "name": "国内直连",

    "type": "select",

    "proxies": [
      "DIRECT"
    ]

  };


  const domesticIcon =
    getGroupIcon("国内直连");


  if (domesticIcon) {

    domesticDirectGroup["icon"] =
      domesticIcon;

  }


  // ================================================================
  // 25. One-click Proxy
  // ================================================================

  const mainSelector = {

    "name": "一键代理",

    "type": "select",

    "proxies":
      availableRegions.concat([
        "国内直连"
      ])

  };


  const mainIcon =
    getGroupIcon("一键代理");


  if (mainIcon) {

    mainSelector["icon"] =
      mainIcon;

  }


  // ================================================================
  // 26. Service groups
  // ================================================================

  function createBusinessGroup(name, preferredRegions) {

    let targets = availableRegions;


    if (
      Array.isArray(preferredRegions) &&
      preferredRegions.length > 0
    ) {

      targets = [];


      preferredRegions.forEach((region) => {

        if (availableRegions.indexOf(region) !== -1) {
          targets.push(region);
        }

      });


      availableRegions.forEach((region) => {

        if (targets.indexOf(region) === -1) {
          targets.push(region);
        }

      });

    }


    const group = {

      "name": name,

      "type": "select",

      "proxies":
        targets.concat([
          "国内直连"
        ])

    };


    const icon =
      getGroupIcon(name);


    if (icon) {
      group["icon"] = icon;
    }


    return group;

  }


  const businessGroups = [

    // OpenAI / Claude block Hong Kong; prefer US / JP / SG first.
    createBusinessGroup("AI", [
      "美国",
      "日本",
      "新加坡",
      "台湾",
      "韩国",
      "香港",
      "加拿大",
      "英国",
      "其他地区"
    ]),

    createBusinessGroup("YouTube"),

    createBusinessGroup("Google"),

    createBusinessGroup("GitHub"),

    createBusinessGroup("Netflix"),

    createBusinessGroup("Disney"),

    createBusinessGroup("Spotify"),

    createBusinessGroup("Crypto"),

    createBusinessGroup("Steam"),

    createBusinessGroup("Telegram"),

    createBusinessGroup("TikTok"),

    // X main site, image and video CDNs must all take the same exit;
    // prefer US / JP / SG, matching the nodes actually in use.
    createBusinessGroup("X", [
      "美国",
      "日本",
      "新加坡",
      "台湾",
      "韩国",
      "加拿大",
      "英国",
      "香港",
      "其他地区"
    ]),

    createBusinessGroup("Apple"),

    createBusinessGroup("Microsoft"),

    createBusinessGroup("软件分流"),

    createBusinessGroup("网络检测"),

    // Melon Ticket blocks datacenter and CN exits; prefer JP/KR/TW/SG
    // residential-ish nodes, DIRECT stays as last fallback in the group.
    createBusinessGroup("Melon", [
      "日本",
      "韩国",
      "台湾",
      "新加坡",
      "美国",
      "香港",
      "加拿大",
      "英国",
      "其他地区"
    ])

  ];


  // ================================================================
  // 27. Final proxy-group architecture
  //
  //   One-click Proxy
  //          ↓
  //   Airport basic groups
  //          ↓
  //   Perfect-Rules service groups
  //          ↓
  //   Perfect-Rules region groups
  //          ↓
  //   Domestic Direct
  //
  // ================================================================

  config["proxy-groups"] =

    [mainSelector]

      .concat(finalPreservedGroups)

      .concat(businessGroups)

      .concat(regionGroups)

      .concat([

        domesticDirectGroup

      ]);


  // Drop dangling references: a preserved airport group may point at an
  // original group that was not preserved. Keep only real nodes,
  // built-in targets and groups that exist in the final config.
  // Loop until stable: dropping a group that became empty may orphan
  // references to it from other groups, and a 3-level chain needs
  // 3 rounds to fully unwind.
  // A group fed by an existing proxy-provider ("use") or include-all is
  // never dropped for having an empty "proxies" list: its nodes come
  // from the provider or from every available proxy.
  let danglingChanged = true;
  while (danglingChanged) {

    danglingChanged = false;

    const liveGroupNames = new Set(
      config["proxy-groups"]
        .filter((group) => group && group.name)
        .map((group) => group.name)
    );

    config["proxy-groups"].forEach((group) => {

      if (!group) {
        return;
      }


      normalizeProviderUse(group);


      if (!Array.isArray(group.proxies)) {
        return;
      }

      const proxiesBefore = group.proxies.length;

      group.proxies = group.proxies.filter((item) => {

        return (
          proxyNameSet.has(item) ||
          builtinTargets[item] ||
          liveGroupNames.has(item)
        );

      });

      if (group.proxies.length !== proxiesBefore) {
        danglingChanged = true;
      }

    });

    const groupsBefore = config["proxy-groups"].length;

    config["proxy-groups"] = config["proxy-groups"].filter((group) => {

      if (!group) {
        return true;
      }


      const providerUseState =
        normalizeProviderUse(group);


      if (providerUseState === false) {
        return false;
      }


      return (
        !Array.isArray(group.proxies) ||
        group.proxies.length > 0 ||
        providerUseState === true ||
        isIncludeAllGroup(group)
      );

    });

    if (config["proxy-groups"].length !== groupsBefore) {
      danglingChanged = true;
    }

  }


  // ================================================================
  // 28. Routing rules
  //
  // Rule Provider order:
  //
  // Ads
  // SteamDownload
  // Steam
  // Software
  // NetworkTest
  // AI
  // YouTube
  // Google
  // GitHub
  // Netflix
  // Disney
  // Spotify
  // Crypto
  // Telegram
  // TikTok
  // Apple
  // Microsoft
  // Private
  // China
  // MATCH
  //
  // YouTube MUST be before Google.
  //
  // ================================================================

  config["rules"] = [

    // --------------------------------------------------------------
    // Private / LAN
    // --------------------------------------------------------------

    "DOMAIN-SUFFIX,lan,DIRECT",

    "DOMAIN-SUFFIX,local,DIRECT",

    "DOMAIN-SUFFIX,localhost,DIRECT",

    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",

    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",

    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",

    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",

    // NTP must not go through the proxy, otherwise time sync fails
    // when the proxy is down. Keep it before the service RULE-SETs:
    // time.apple.com is in GEOSITE,apple, so a late DST-PORT rule
    // would never fire for it.
    "DST-PORT,123,DIRECT",

    // Melon Ticket bans proxy IPs: DIRECT only, fake-ip filtered above
    "DOMAIN-SUFFIX,melon.com,DIRECT",
    "DOMAIN-SUFFIX,melon.co.kr,DIRECT",
    "DOMAIN-SUFFIX,kakaoent.com,DIRECT",
    "DOMAIN-SUFFIX,inicis.com,DIRECT",


    // --------------------------------------------------------------
    // Ads / Tracking
    // --------------------------------------------------------------

    "RULE-SET,Ads,REJECT",


    // --------------------------------------------------------------
    // Steam
    // --------------------------------------------------------------

    // Download CDN traffic stays DIRECT to avoid wasting proxy traffic.
    "RULE-SET,SteamDownload,DIRECT",

    "RULE-SET,Steam,Steam",


    // --------------------------------------------------------------
    // Software (process name, desktop only)
    // --------------------------------------------------------------

    "RULE-SET,Software,软件分流",


    // --------------------------------------------------------------
    // Network Test
    // --------------------------------------------------------------

    "RULE-SET,NetworkTest,网络检测",


    // --------------------------------------------------------------
    // AI
    // --------------------------------------------------------------

    "RULE-SET,AI,AI",


    // --------------------------------------------------------------
    // YouTube
    // --------------------------------------------------------------

    "RULE-SET,YouTube,YouTube",


    // --------------------------------------------------------------
    // Google
    // --------------------------------------------------------------

    "RULE-SET,Google,Google",


    // --------------------------------------------------------------
    // GitHub
    // --------------------------------------------------------------

    "RULE-SET,GitHub,GitHub",


    // --------------------------------------------------------------
    // Netflix
    // --------------------------------------------------------------

    "RULE-SET,Netflix,Netflix",


    // --------------------------------------------------------------
    // Disney
    // --------------------------------------------------------------

    "RULE-SET,Disney,Disney",


    // --------------------------------------------------------------
    // Spotify
    // --------------------------------------------------------------

    "RULE-SET,Spotify,Spotify",


    // --------------------------------------------------------------
    // Crypto
    // --------------------------------------------------------------

    "RULE-SET,Crypto,Crypto",


    // --------------------------------------------------------------
    // Telegram
    // --------------------------------------------------------------

    "RULE-SET,Telegram,Telegram",


    // --------------------------------------------------------------
    // TikTok
    // --------------------------------------------------------------

    "RULE-SET,TikTok,TikTok",


    // --------------------------------------------------------------
    // X (Twitter)
    // --------------------------------------------------------------

    // Inline on purpose: one file to push, no new rule-provider
    // file waiting on CDN cache. Covers the main site plus the
    // image/video CDN (twimg) and short links (t.co), which is
    // where rule mode used to split X across exits.
    "DOMAIN-SUFFIX,x.com,X",

    "DOMAIN-SUFFIX,twitter.com,X",

    "DOMAIN-SUFFIX,twimg.com,X",

    "DOMAIN-SUFFIX,t.co,X",

    "DOMAIN-SUFFIX,twitter.co,X",


    // --------------------------------------------------------------
    // Apple
    // --------------------------------------------------------------

    "RULE-SET,Apple,Apple",


    // --------------------------------------------------------------
    // Microsoft
    // --------------------------------------------------------------

    "RULE-SET,Microsoft,Microsoft",


    // --------------------------------------------------------------
    // Private
    // --------------------------------------------------------------

    "GEOSITE,private,国内直连",

    "GEOIP,private,国内直连,no-resolve",


    // --------------------------------------------------------------
    // China
    // --------------------------------------------------------------

    "GEOSITE,cn,国内直连",

    "GEOIP,cn,国内直连,no-resolve",


    // --------------------------------------------------------------
    // Final
    // --------------------------------------------------------------

    "MATCH,一键代理"

  ];


  // ================================================================
  // 29. Return generated config
  // ================================================================

  return config;

};
