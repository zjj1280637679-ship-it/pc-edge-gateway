    (function () {
      var CTX = window.__EDGELITE_CTX__ || {};

      var I18N = {
        "zh-CN": {
          lang_short: "中文",
          aria_lang: "切换界面语言",
          aria_skin: "切换界面皮肤",
          skin_white: "白纸",
          skin_warm: "暖黄",
          skin_glass: "液态玻璃",
          aria_copy_local: "复制通道地址",
          aria_close_hint: "关闭提示",
          btn_refresh: "刷新状态",
          btn_copy: "复制",
          btn_copied: "已复制",
          btn_copy_badge: "复制介绍函",
          btn_badge_copied: "已复制介绍函",
          sec_skill: "技能文档（Skill Document）",
          btn_open_skill: "打开 /skill",
          btn_save_skill: "保存技能文档",
          btn_reset_skill: "恢复默认",
          skill_saved: "已保存",
          skill_reset_ok: "已恢复默认技能文档",
          skill_save_err: "保存失败",
          skill_default_tag: "默认模板",
          skill_custom_tag: "已自定义",
          btn_retry: "重试",
          btn_retry_channels: "重试通道",
          hero_ok: "运行中",
          hero_starting: "降级运行",
          hero_error: "需要关注",
          chip_ok: "运行中",
          chip_starting: "降级中",
          chip_error: "需处理",
          tray_running_long: "常驻托盘运行中",
          tray_off_long: "无托盘模式",
          tray_running_short: "运行中",
          tray_off_short: "未开启",
          hot_title: "后台托管与快捷操作",
          hot_sub: "核心服务与常用控制",
          hot_host: "后台托管",
          hot_tray: "托盘常驻",
          hot_badge_desc: "含网址与密钥 · 接入后读 /skill",
          hot_badge_tip: "仅本机点击时写入剪贴板，请勿公开分享",
          toast_intro_no_secret: "已复制（未检测到 data\\secret.txt，请检查密钥文件）",
          toast_intro_err: "读取介绍函失败（仅限本机回环访问）",
          hot_recheck: "重新检查",
          hot_stop: "停止 / 卸载指引",
          stop_guide_title: "不会因误点直接停止后台服务",
          stop_guide_body: "如需停止或卸载：请右键点击右下角系统托盘中的 EdgeLite 图标选择退出，或在 Windows“已安装的应用”中管理 / 运行 Uninstall_EdgeLite_v4.vbs。",
          sec_channels: "通道",
          sec_summary: "运行摘要",
          sec_summary_meta: "本机隔离",
          sec_ext: "找回与扩展",
          sec_ext_meta: "按需开启，默认零配置",
          sec_ssh_backup: "SSH 备用隧道",
          sec_ssh_meta: "白名单节点 · 钉死 host key · 短期独立令牌",
          ssh_provider_label: "节点",
          ssh_state_running: "运行中",
          ssh_state_stopped: "未启动",
          ssh_kh_pinned: "known_hosts 已钉死",
          ssh_kh_missing: "known_hosts 未钉死",
          ssh_tok_none: "令牌: 无活跃",
          btn_ssh_start: "启动隧道",
          btn_ssh_stop: "停止",
          btn_ssh_revoke: "撤销令牌",
          btn_ssh_pin: "固定 Host Key",
          btn_ssh_pin_confirm: "确认固定",
          btn_cancel: "取消",
          btn_copy: "复制",
          btn_reveal: "显示",
          btn_hide: "隐藏",
          btn_save: "保存",
          btn_probe: "测试连通",
          lbl_public_url: "公网 URL",
          lbl_one_time_tok: "一次性令牌",
          sec_upstream: "上游 MCP 服务",
          up_unconfigured: "未配置",
          up_configured: "已配置",
          sec_footer: "分发与架构详情",
          ch_local: "本机回环",
          ch_primary_badge: "主通道",
          ch_signal_direct: "仅回环管理",
          ch_connected: "已连接",
          ch_empty: "无活跃公网入口（可启用 SSH 备用隧道）",
          sum_env_ok: "100% 就绪",
          sum_env_desc: "本地隔离就绪",
          kv_env: "环境",
          kv_auth: "鉴权",
          kv_tray: "常驻托盘",
          kv_port: "监听端口",
          val_auth_ok: "口令已配置",
          badge_active: "活跃",
          badge_off: "关闭",
          pill_ok: "正常",
          pill_warn: "降级",
          pill_err: "异常",
          state_idle: "待命",
          ext_recovery: "找回",
          rec_desc: "被动带外找回通道，仅在需要时投递路由摘要，绝不泄露任何密钥。",
          ext_domain: "自定义域名",
          ext_tunnel: "命名隧道",
          ext_email: "找回邮箱",
          ext_delivered: "已投递",
          ext_passive: "静默待命",
          ext_enabled: "已启用",
          ext_ondemand: "按需开启",
          exc_title: "最近异常",
          exc_none: "一切正常，暂无异常",
          exc_detected: "检测到待处理异常",
          exc_checked_at: "最后检查",
          toast_tray_on: "系统托盘常驻运行中（右下角可右键管理）",
          toast_tray_off: "当前为无托盘模式，可在桌面快捷方式随时打开面板",
          toast_recheck: "正在重新检查通道连通性…",
          fmt_count: function (n) { return n + " 项"; },
          fmt_uptime: function (s) {
            if (s < 60) return "已运行 " + s + " 秒";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("已运行 " + m + " 分 " + rs + " 秒") : ("已运行 " + m + " 分钟");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("已运行 " + h + " 小时 " + rm + " 分") : ("已运行 " + h + " 小时");
            var d = Math.floor(h / 24), rh = h % 24;
            return "已运行 " + d + " 天 " + rh + " 小时";
          }
        },
        "en": {
          lang_short: "EN",
          aria_lang: "Switch language",
          aria_skin: "Switch skin",
          skin_white: "White",
          skin_warm: "Warm",
          skin_glass: "Glass",
          aria_copy_local: "Copy channel address",
          aria_close_hint: "Close hint",
          btn_refresh: "Refresh",
          btn_copy: "Copy",
          btn_copied: "Copied",
          btn_copy_badge: "Copy Intro Letter",
          btn_badge_copied: "Intro Letter Copied",
          sec_skill: "Skill Document",
          btn_open_skill: "Open /skill",
          btn_save_skill: "Save Skill Doc",
          btn_reset_skill: "Reset Default",
          skill_saved: "Saved",
          skill_reset_ok: "Restored default skill doc",
          skill_save_err: "Save failed",
          skill_default_tag: "Default template",
          skill_custom_tag: "Custom",
          btn_retry: "Retry",
          btn_retry_channels: "Retry",
          hero_ok: "Running",
          hero_starting: "Degraded",
          hero_error: "Needs Attention",
          chip_ok: "Running",
          chip_starting: "Degraded",
          chip_error: "Issue",
          tray_running_long: "Tray icon active",
          tray_off_long: "No-tray mode",
          tray_running_short: "Active",
          tray_off_short: "Off",
          hot_title: "Hosting & Quick Controls",
          hot_sub: "Core service & everyday actions",
          hot_host: "Background Host",
          hot_tray: "System Tray",
          hot_badge_desc: "Includes URL & key · read /skill after connect",
          hot_badge_tip: "Copied to clipboard on local click only; do not share publicly",
          toast_intro_no_secret: "Copied (data\\secret.txt not found; check key file)",
          toast_intro_err: "Failed to load intro letter (loopback only)",
          hot_recheck: "Re-check",
          hot_stop: "Stop / Uninstall",
          stop_guide_title: "Stray clicks won't stop the gateway",
          stop_guide_body: "To stop or uninstall: right-click the EdgeLite tray icon in the bottom-right corner and quit, or manage it in Windows Installed Apps / Uninstall_EdgeLite_v4.vbs.",
          sec_channels: "Channels",
          sec_summary: "Summary",
          sec_summary_meta: "Local only",
          sec_ext: "Recovery & Extensions",
          sec_ext_meta: "Optional, zero setup by default",
          sec_ssh_backup: "SSH Backup Tunnel",
          sec_ssh_meta: "Allowlisted hosts · Pinned host key · Ephemeral token",
          ssh_provider_label: "Provider",
          ssh_state_running: "Running",
          ssh_state_stopped: "Stopped",
          ssh_kh_pinned: "known_hosts pinned",
          ssh_kh_missing: "known_hosts unpinned",
          ssh_tok_none: "Token: none",
          btn_ssh_start: "Start Tunnel",
          btn_ssh_stop: "Stop",
          btn_ssh_revoke: "Revoke Token",
          btn_ssh_pin: "Pin Host Key",
          btn_ssh_pin_confirm: "Confirm Pin",
          btn_cancel: "Cancel",
          btn_copy: "Copy",
          btn_reveal: "Reveal",
          btn_hide: "Hide",
          btn_save: "Save",
          btn_probe: "Probe",
          lbl_public_url: "Public URL",
          lbl_one_time_tok: "One-time Token",
          sec_upstream: "Upstream MCP",
          up_unconfigured: "Unconfigured",
          up_configured: "Configured",
          sec_footer: "Distribution & Architecture",
          ch_local: "Local Loopback",
          ch_primary_badge: "Primary",
          ch_signal_direct: "Loopback only",
          ch_connected: "Connected",
          ch_empty: "No active public ingress (SSH backup tunnel available)",
          sum_env_ok: "100% Ready",
          sum_env_desc: "Local sandbox ready",
          kv_env: "Environment",
          kv_auth: "Auth Key",
          kv_tray: "System Tray",
          kv_port: "Listen Port",
          val_auth_ok: "Configured",
          badge_active: "On",
          badge_off: "Off",
          pill_ok: "Healthy",
          pill_warn: "Degraded",
          pill_err: "Error",
          state_idle: "Standby",
          ext_recovery: "Recovery",
          rec_desc: "Passive out-of-band recovery channel; delivers route summaries only when needed and never exposes secrets.",
          ext_domain: "Custom Domain",
          ext_tunnel: "Named Tunnel",
          ext_email: "Backup Email",
          ext_delivered: "Delivered",
          ext_passive: "Standby",
          ext_enabled: "On",
          ext_ondemand: "On demand",
          exc_title: "Recent Issues",
          exc_none: "All clear, no recent issues",
          exc_detected: "Pending issue detected",
          exc_checked_at: "Checked at",
          toast_tray_on: "System tray icon is active in your taskbar corner",
          toast_tray_off: "Running without tray icon; use desktop shortcut anytime",
          toast_recheck: "Re-checking channel connectivity…",
          fmt_count: function (n) { return n + (n === 1 ? " item" : " items"); },
          fmt_uptime: function (s) {
            if (s < 60) return "Up " + s + "s";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("Up " + m + "m " + rs + "s") : ("Up " + m + "m");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("Up " + h + "h " + rm + "m") : ("Up " + h + "h");
            var d = Math.floor(h / 24), rh = h % 24;
            return "Up " + d + "d " + rh + "h";
          }
        },
        "ja": {
          lang_short: "日本語",
          aria_lang: "言語を切り替え",
          aria_skin: "スキンを切替",
          skin_white: "白紙",
          skin_warm: "暖黄",
          skin_glass: "液体ガラス",
          aria_copy_local: "チャンネルアドレスをコピー",
          aria_close_hint: "ヒントを閉じる",
          btn_refresh: "更新",
          btn_copy: "コピー",
          btn_copied: "コピー済",
          btn_copy_badge: "紹介状をコピー",
          btn_badge_copied: "紹介状をコピー済",
          sec_skill: "スキル文書（Skill Document）",
          btn_open_skill: "/skill を開く",
          btn_save_skill: "スキル文書を保存",
          btn_reset_skill: "既定に戻す",
          skill_saved: "保存しました",
          skill_reset_ok: "既定テンプレートに復元しました",
          skill_save_err: "保存に失敗しました",
          skill_default_tag: "既定テンプレート",
          skill_custom_tag: "カスタム",
          btn_retry: "再試行",
          btn_retry_channels: "再試行",
          hero_ok: "稼働中",
          hero_starting: "低下中",
          hero_error: "要確認",
          chip_ok: "稼働中",
          chip_starting: "低下中",
          chip_error: "異常",
          tray_running_long: "トレイ常駐中",
          tray_off_long: "トレイなし",
          tray_running_short: "稼働中",
          tray_off_short: "オフ",
          hot_title: "バックグラウンド & クイック操作",
          hot_sub: "主要サービスとよく使う操作",
          hot_host: "常駐ホスト",
          hot_tray: "トレイ常駐",
          hot_badge_desc: "URLと鍵を含む · 接続後に /skill を参照",
          hot_badge_tip: "ローカル操作時のみクリップボードへ保存します。公開共有しないでください",
          toast_intro_no_secret: "コピー済（data\\secret.txt が見つかりません）",
          toast_intro_err: "紹介状の取得に失敗しました（ローカル回線のみ）",
          hot_recheck: "再チェック",
          hot_stop: "停止 / 削除案内",
          stop_guide_title: "誤クリックで停止しない安全設計です",
          stop_guide_body: "停止または削除する場合：画面右下のトレイアイコンを右クリックして終了するか、Windows の「インストールされているアプリ」/ Uninstall_EdgeLite_v4.vbs を使用してください。",
          sec_channels: "チャンネル",
          sec_summary: "稼働サマリー",
          sec_summary_meta: "ローカル隔離",
          sec_ext: "復旧と拡張機能",
          sec_ext_meta: "必要時のみ有効化",
          sec_ssh_backup: "SSH 予備トンネル",
          sec_ssh_meta: "許可リスト · host key 固定 · 短期独立トークン",
          ssh_provider_label: "ノード",
          ssh_state_running: "稼働中",
          ssh_state_stopped: "停止中",
          ssh_kh_pinned: "known_hosts 固定済",
          ssh_kh_missing: "known_hosts 未固定",
          ssh_tok_none: "トークン: なし",
          btn_ssh_start: "トンネル開始",
          btn_ssh_stop: "停止",
          btn_ssh_revoke: "トークン失効",
          btn_ssh_pin: "Host Key 固定",
          btn_ssh_pin_confirm: "固定を確定",
          btn_cancel: "キャンセル",
          btn_copy: "コピー",
          btn_reveal: "表示",
          btn_hide: "非表示",
          btn_save: "保存",
          btn_probe: "疎通確認",
          lbl_public_url: "公開 URL",
          lbl_one_time_tok: "ワンタイムトークン",
          sec_upstream: "上流 MCP サービス",
          up_unconfigured: "未設定",
          up_configured: "設定済み",
          sec_footer: "配布と構成の詳細",
          ch_local: "ローカル回線",
          ch_primary_badge: "メイン",
          ch_signal_direct: "ループバックのみ",
          ch_connected: "接続済",
          ch_empty: "公開入口なし（SSH予備トンネル利用可）",
          sum_env_ok: "100% 準備OK",
          sum_env_desc: "ローカル隔離で稼働",
          kv_env: "環境",
          kv_auth: "認証鍵",
          kv_tray: "トレイ常駐",
          kv_port: "待受ポート",
          val_auth_ok: "設定済",
          badge_active: "有効",
          badge_off: "オフ",
          pill_ok: "正常",
          pill_warn: "低下",
          pill_err: "異常",
          state_idle: "待機",
          ext_recovery: "復旧",
          rec_desc: "受動的な帯域外復旧チャンネル。必要時のみ経路要約を送信し、秘密鍵は絶対に露出しません。",
          ext_domain: "独自ドメイン",
          ext_tunnel: "名前付トンネル",
          ext_email: "復旧メール",
          ext_delivered: "送信済",
          ext_passive: "静穏待機",
          ext_enabled: "有効",
          ext_ondemand: "必要時",
          exc_title: "最近の異常",
          exc_none: "すべて正常、異常はありません",
          exc_detected: "要確認の異常があります",
          exc_checked_at: "最終確認",
          toast_tray_on: "システムトレイに常駐しています（右クリックで管理）",
          toast_tray_off: "トレイなしモードです（デスクトップから開けます）",
          toast_recheck: "チャンネル接続を再確認しています…",
          fmt_count: function (n) { return n + " 件"; },
          fmt_uptime: function (s) {
            if (s < 60) return "稼働 " + s + " 秒";
            var m = Math.floor(s / 60), rs = s % 60;
            if (m < 60) return rs ? ("稼働 " + m + " 分 " + rs + " 秒") : ("稼働 " + m + " 分");
            var h = Math.floor(m / 60), rm = m % 60;
            if (h < 24) return rm ? ("稼働 " + h + " 時間 " + rm + " 分") : ("稼働 " + h + " 時間");
            var d = Math.floor(h / 24), rh = h % 24;
            return "稼働 " + d + " 日 " + rh + " 時間";
          }
        }
      };

      var currentLang = "zh-CN";
      try {
        var savedLang = localStorage.getItem('edgelite_lang');
        if (savedLang && I18N[savedLang]) currentLang = savedLang;
      } catch (e) {}

      function applyLang(lang) {
        if (!I18N[lang]) lang = "zh-CN";
        currentLang = lang;
        var dict = I18N[lang];
        document.documentElement.setAttribute('lang', lang);
        var langLabel = document.getElementById('langLabel');
        if (langLabel) langLabel.textContent = dict.lang_short;

        var nodes = document.querySelectorAll('[data-i18n]');
        for (var i = 0; i < nodes.length; i++) {
          var k = nodes[i].getAttribute('data-i18n');
          if (k && typeof dict[k] === 'string') nodes[i].textContent = dict[k];
        }
        var titles = document.querySelectorAll('[data-i18n-title]');
        for (var j = 0; j < titles.length; j++) {
          var tk = titles[j].getAttribute('data-i18n-title');
          if (tk && typeof dict[tk] === 'string') titles[j].setAttribute('title', dict[tk]);
        }
        var arias = document.querySelectorAll('[data-i18n-aria]');
        for (var a = 0; a < arias.length; a++) {
          var ak = arias[a].getAttribute('data-i18n-aria');
          if (ak && typeof dict[ak] === 'string') arias[a].setAttribute('aria-label', dict[ak]);
        }

        var heroTitle = document.getElementById('heroTitle');
        var chipText = document.getElementById('statusChipText');
        if (heroTitle) heroTitle.textContent = dict['hero_' + CTX.heroState] || dict.hero_ok;
        if (chipText) chipText.textContent = dict['chip_' + CTX.heroState] || dict.chip_ok;

        var heroUptime = document.getElementById('heroUptime');
        var sumUptime = document.getElementById('sumUptime');
        var upText = dict.fmt_uptime(CTX.uptimeS);
        if (heroUptime) heroUptime.textContent = upText;
        if (sumUptime) sumUptime.textContent = upText;

        var chCount = document.getElementById('chCount');
        if (chCount) chCount.textContent = dict.fmt_count(CTX.channelCount);

        var opts = document.querySelectorAll('.lang-opt');
        for (var o = 0; o < opts.length; o++) {
          var ol = opts[o].getAttribute('data-lang');
          var isAct = ol === lang;
          opts[o].classList.toggle('is-active', isAct);
          var spans = opts[o].querySelectorAll('span');
          if (spans.length >= 2) spans[1].textContent = isAct ? '✓' : '';
        }
        try { localStorage.setItem('edgelite_lang', lang); } catch (e) {}
      }

      var toastTimer = null;
      function showToast(msg) {
        var t = document.getElementById('toast');
        var tt = document.getElementById('toastText');
        if (!t || !tt) return;
        tt.textContent = msg;
        t.classList.add('is-show');
        if (toastTimer) clearTimeout(toastTimer);
        toastTimer = setTimeout(function () { t.classList.remove('is-show'); }, 2000);
      }

      var langBtn = document.getElementById('langBtn');
      var langMenu = document.getElementById('langMenu');
      if (langBtn && langMenu) {
        langBtn.addEventListener('click', function (ev) {
          ev.stopPropagation();
          var open = langMenu.classList.toggle('is-open');
          langBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
        var langOpts = langMenu.querySelectorAll('.lang-opt');
        for (var lo = 0; lo < langOpts.length; lo++) {
          langOpts[lo].addEventListener('click', function () {
            applyLang(this.getAttribute('data-lang') || 'zh-CN');
            langMenu.classList.remove('is-open');
            langBtn.setAttribute('aria-expanded', 'false');
          });
        }
        document.addEventListener('click', function () {
          langMenu.classList.remove('is-open');
          langBtn.setAttribute('aria-expanded', 'false');
        });
        document.addEventListener('keydown', function (ev) {
          if (ev.key === 'Escape') {
            langMenu.classList.remove('is-open');
            langBtn.setAttribute('aria-expanded', 'false');
          }
        });
      }

      var SKINS = [
        { id: 'white', labelKey: 'skin_white', swatchClass: 'is-white' },
        { id: 'warm',  labelKey: 'skin_warm',  swatchClass: 'is-warm' },
        { id: 'glass', labelKey: 'skin_glass', swatchClass: 'is-glass' }
      ];
      var SKIN_IDS = SKINS.map(function (s) { return s.id; });
      function applySkin(skinId) {
        var norm = SKIN_IDS.indexOf(skinId) !== -1 ? skinId : 'white';
        document.documentElement.setAttribute('data-skin', norm);
        var btns = document.querySelectorAll('[data-set-skin]');
        for (var i = 0; i < btns.length; i++) {
          btns[i].classList.toggle('is-active', btns[i].getAttribute('data-set-skin') === norm);
        }
        try {
          localStorage.setItem('edgelite_skin', norm);
          localStorage.removeItem('edgelite_theme');
        } catch (e) {}
      }
      (function () {
        var sw = document.getElementById('skinSwitch');
        if (sw) {
          var dict = I18N[currentLang] || I18N['zh-CN'];
          sw.innerHTML = '';
          for (var si = 0; si < SKINS.length; si++) {
            var def = SKINS[si];
            var btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'skin-opt';
            btn.setAttribute('data-set-skin', def.id);
            var dot = document.createElement('span');
            dot.className = 'skin-swatch ' + def.swatchClass;
            dot.setAttribute('aria-hidden', 'true');
            var lbl = document.createElement('span');
            lbl.setAttribute('data-i18n', def.labelKey);
            lbl.textContent = dict[def.labelKey] || def.id;
            btn.appendChild(dot);
            btn.appendChild(lbl);
            btn.addEventListener('click', (function (id) {
              return function () { applySkin(id); };
            })(def.id));
            sw.appendChild(btn);
          }
        }
        var cur = 'white';
        try {
          var s = localStorage.getItem('edgelite_skin');
          if (SKIN_IDS.indexOf(s) !== -1) {
            cur = s;
          } else {
            var legacy = localStorage.getItem('edgelite_theme');
            if (SKIN_IDS.indexOf(legacy) !== -1) cur = legacy;
          }
        } catch (e) {}
        applySkin(cur);
      })();
      (function () {
        var tb = document.querySelector('.topbar');
        if (!tb) return;
        function syncScroll() {
          tb.classList.toggle('is-scrolled', (window.scrollY || 0) > 8);
        }
        window.addEventListener('scroll', syncScroll, { passive: true });
        syncScroll();
      })();

      var skillEditor = document.getElementById('skillEditor');
      var skillMeta = document.getElementById('skillMeta');
      var skillSaveBtn = document.getElementById('skillSaveBtn');
      var skillResetBtn = document.getElementById('skillResetBtn');
      function updateSkillMeta(isDefault, updatedAt) {
        if (!skillMeta) return;
        var d = I18N[currentLang];
        var tag = isDefault ? d.skill_default_tag : d.skill_custom_tag;
        skillMeta.textContent = 'data/skill_doc.md · ' + tag + (updatedAt ? (' · ' + updatedAt) : '');
      }
      function loadSkillDoc() {
        if (!skillEditor) return;
        fetch('/api/skill')
          .then(function (r) { return r.json(); })
          .then(function (data) {
            if (data && typeof data.content === 'string') {
              skillEditor.value = data.content;
              updateSkillMeta(!!data.is_default, data.updated_at || '');
            }
          })
          .catch(function () {});
      }
      if (skillSaveBtn && skillEditor) {
        skillSaveBtn.addEventListener('click', function () {
          var d = I18N[currentLang];
          skillSaveBtn.disabled = true;
          fetch('/api/skill', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ content: skillEditor.value })
          })
            .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
            .then(function (res) {
              if (res.ok && res.j && res.j.ok) {
                skillSaveBtn.classList.add('is-saved');
                updateSkillMeta(false, res.j.updated_at || '');
                showToast(d.skill_saved);
                setTimeout(function () { skillSaveBtn.classList.remove('is-saved'); }, 1600);
              } else {
                showToast(d.skill_save_err);
              }
            })
            .catch(function () { showToast(d.skill_save_err); })
            .finally(function () { skillSaveBtn.disabled = false; });
        });
      }
      if (skillResetBtn && skillEditor) {
        skillResetBtn.addEventListener('click', function () {
          var d = I18N[currentLang];
          skillResetBtn.disabled = true;
          fetch('/api/skill/reset', { method: 'POST' })
            .then(function (r) { return r.json(); })
            .then(function (data) {
              if (data && typeof data.content === 'string') {
                skillEditor.value = data.content;
                updateSkillMeta(true, data.updated_at || '');
                showToast(d.skill_reset_ok);
              }
            })
            .catch(function () { showToast(d.skill_save_err); })
            .finally(function () { skillResetBtn.disabled = false; });
        });
      }
      loadSkillDoc();

      var hotTrayBtn = document.getElementById('hotTrayBtn');
      if (hotTrayBtn) {
        hotTrayBtn.addEventListener('click', function () {
          var d = I18N[currentLang];
          showToast(CTX.trayActive ? d.toast_tray_on : d.toast_tray_off);
        });
      }

      var hotStopBtn = document.getElementById('hotStopBtn');
      var stopGuide = document.getElementById('stopGuide');
      var stopGuideClose = document.getElementById('stopGuideClose');
      if (hotStopBtn && stopGuide) {
        hotStopBtn.addEventListener('click', function () {
          var open = stopGuide.classList.toggle('is-open');
          hotStopBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
        });
      }
      if (stopGuideClose && stopGuide && hotStopBtn) {
        stopGuideClose.addEventListener('click', function () {
          stopGuide.classList.remove('is-open');
          hotStopBtn.setAttribute('aria-expanded', 'false');
        });
      }

      function writeClipboard(text, cb) {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(cb, function () {
            fallbackCopy(text);
            cb();
          });
        } else {
          fallbackCopy(text);
          cb();
        }
      }

      function fallbackCopy(text) {
        var ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        try { document.execCommand('copy'); } catch (e) {}
        document.body.removeChild(ta);
      }

      var copyBtns = document.querySelectorAll('[data-copy]');
      for (var c = 0; c < copyBtns.length; c++) {
        copyBtns[c].addEventListener('click', function () {
          var btn = this;
          var text = btn.getAttribute('data-copy') || '';
          var d = I18N[currentLang];
          var labelEl = btn.querySelector('[data-i18n="btn_copy"]') || btn.querySelector('span');
          writeClipboard(text, function () {
            if (labelEl) labelEl.textContent = d.btn_copied;
            showToast(d.btn_copied + ': ' + text);
            setTimeout(function () {
              if (labelEl) labelEl.textContent = I18N[currentLang].btn_copy;
            }, 1500);
          });
        });
      }

      var checkSvg = '<svg class="btn-ico-md" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M8.5 12.2l2.3 2.3 4.7-5"/></svg>';
      var badgeBtns = document.querySelectorAll('[data-copy-badge]');
      for (var b = 0; b < badgeBtns.length; b++) {
        badgeBtns[b].addEventListener('click', function () {
          var btn = this;
          var d = I18N[currentLang];
          var labelEl = btn.querySelector('[data-i18n="btn_copy_badge"]');
          var icoWrap = document.getElementById('hotBadgeIco');
          var origIco = icoWrap ? icoWrap.innerHTML : '';
          btn.disabled = true;
          fetch('/api/intro', { cache: 'no-store' })
            .then(function (r) {
              if (!r.ok) throw new Error('http_' + r.status);
              return r.json();
            })
            .then(function (data) {
              if (!data || typeof data.intro !== 'string') throw new Error('bad_payload');
              writeClipboard(data.intro, function () {
                if (labelEl) labelEl.textContent = d.btn_badge_copied;
                btn.classList.add('is-copied');
                if (icoWrap) icoWrap.innerHTML = checkSvg;
                showToast(data.has_secret ? d.btn_badge_copied : d.toast_intro_no_secret);
                setTimeout(function () {
                  if (labelEl) labelEl.textContent = I18N[currentLang].btn_copy_badge;
                  btn.classList.remove('is-copied');
                  if (icoWrap) icoWrap.innerHTML = origIco;
                }, 1800);
              });
            })
            .catch(function () {
              showToast(d.toast_intro_err);
            })
            .finally(function () {
              btn.disabled = false;
            });
        });
      }

      window.retryStage = function (stage, btn) {
        if (btn) btn.disabled = true;
        showToast(I18N[currentLang].toast_recheck);
        fetch('/retry/' + stage, { method: 'POST' })
          .then(function () { location.reload(); })
          .catch(function () { if (btn) btn.disabled = false; });
      };

      // SSH Backup Tunnel controls (secret-free status only)
      var sshStatePill = document.getElementById('sshStatePill');
      var sshKhPill = document.getElementById('sshKhPill');
      var sshTokPill = document.getElementById('sshTokPill');
      var sshProviderSelect = document.getElementById('sshProviderSelect');
      var sshFeedback = document.getElementById('sshFeedback');
      var sshStartBtn = document.getElementById('sshStartBtn');
      var sshStopBtn = document.getElementById('sshStopBtn');
      var sshRevokeBtn = document.getElementById('sshRevokeBtn');
      var sshPinBtn = document.getElementById('sshPinBtn');
      var sshPinPreview = document.getElementById('sshPinPreview');
      var sshPinList = document.getElementById('sshPinList');
      var sshPinConfirmBtn = document.getElementById('sshPinConfirmBtn');
      var sshPinCancelBtn = document.getElementById('sshPinCancelBtn');
      var sshCustomVpsRow = document.getElementById('sshCustomVpsRow');
      var sshUrlRow = document.getElementById('sshUrlRow');
      var sshPublicUrl = document.getElementById('sshPublicUrl');
      var sshCopyUrlBtn = document.getElementById('sshCopyUrlBtn');
      var sshTokBox = document.getElementById('sshTokBox');
      var sshTokValue = document.getElementById('sshTokValue');
      var sshTokRevealBtn = document.getElementById('sshTokRevealBtn');
      var sshTokCopyBtn = document.getElementById('sshTokCopyBtn');
      var _oneTimeToken = '';
      var _tokRevealed = false;
      var _pendingPinLines = [];
      var _pollTimers = {};

      window.copyTextEl = function (elId, btn) {
        var el = document.getElementById(elId);
        if (!el || !el.textContent) return;
        navigator.clipboard && navigator.clipboard.writeText(el.textContent).then(function () {
          if (btn) { var old = btn.textContent; btn.textContent = 'OK'; setTimeout(function () { btn.textContent = old; }, 1200); }
        }).catch(function () {});
      };

      function _lineErr(st) {
        if (!st) return '';
        var tel = st.telemetry || {};
        return st.last_error || tel.last_error_code || '';
      }

      function _syncCustomVpsRow() {
        if (!sshCustomVpsRow || !sshProviderSelect) return;
        sshCustomVpsRow.hidden = (sshProviderSelect.value !== 'custom_vps');
      }

      function _getVpsPayload() {
        if (!sshProviderSelect || sshProviderSelect.value !== 'custom_vps') return {};
        return {
          private_vps_host: (document.getElementById('vpsHost') || {}).value || '',
          private_vps_port: Number((document.getElementById('vpsPort') || {}).value || 22),
          private_vps_user: (document.getElementById('vpsUser') || {}).value || '',
          private_vps_remote_port: Number((document.getElementById('vpsRemotePort') || {}).value || 80),
          identity_file: (document.getElementById('vpsIdentity') || {}).value || ''
        };
      }

      function _renderOneTimeTok() {
        if (!sshTokBox || !sshTokValue) return;
        if (!_oneTimeToken) {
          sshTokBox.hidden = true;
          sshTokValue.textContent = '';
          return;
        }
        sshTokBox.hidden = false;
        sshTokValue.textContent = _tokRevealed ? _oneTimeToken : '********************';
        if (sshTokRevealBtn) {
          var d = I18N[currentLang];
          sshTokRevealBtn.textContent = _tokRevealed ? d.btn_hide : d.btn_reveal;
        }
      }

      function _clearOneTimeTok() {
        _oneTimeToken = '';
        _tokRevealed = false;
        _renderOneTimeTok();
      }

      function _stopPoll(name) {
        if (_pollTimers[name]) { clearInterval(_pollTimers[name]); delete _pollTimers[name]; }
      }

      function _startPoll(name) {
        _stopPoll(name);
        var ticks = 0;
        _pollTimers[name] = setInterval(function () {
          ticks++;
          fetch('/status?format=json', { cache: 'no-store' })
            .then(function (r) { return r.json(); })
            .then(function (data) {
              if (!data) return;
              if (name === 'ssh_backup' && (data.lines && data.lines.ssh_backup)) {
                renderSshStatus((data.lines && data.lines.ssh_backup));
                var st = (data.lines && data.lines.ssh_backup);
                if (st.public_url) {
                  setSshFeedback('online: ' + st.public_url, 'ok');
                  _stopPoll(name);
                } else if (!st.running) {
                  var e = _lineErr(st);
                  setSshFeedback(e ? ('failed: ' + e) : 'stopped', 'err');
                  _stopPoll(name);
                }
              } else if (data.lines && data.lines[name]) {
                renderLineCard(name, data.lines[name]);
                var lst = data.lines[name];
                var fb = document.getElementById('lineFeedback_' + name);
                if (lst.public_url) {
                  if (fb) { fb.textContent = 'online: ' + lst.public_url; fb.className = 'ssh-feedback is-ok'; }
                  _stopPoll(name);
                } else if (!lst.running) {
                  var le = _lineErr(lst);
                  if (fb) { fb.textContent = le ? ('failed: ' + le) : 'stopped'; fb.className = 'ssh-feedback is-err'; }
                  _stopPoll(name);
                }
              }
              if (ticks >= 20) _stopPoll(name);
            })
            .catch(function () { if (ticks >= 20) _stopPoll(name); });
        }, 1000);
      }

      function renderLineCard(name, st) {
        if (!st) return;
        var pill = document.getElementById('lineState_' + name);
        var d = I18N[currentLang];
        if (pill) {
          if (!st.running) {
            pill.textContent = d.ssh_state_stopped;
            pill.className = 'pill pill-idle';
          } else if (st.ready_verified) {
            var lat = (typeof st.latency_ms === 'number') ? (' · ' + st.latency_ms + 'ms') : '';
            pill.textContent = 'ready_verified' + lat;
            pill.className = 'pill pill-ok';
          } else {
            pill.textContent = 'starting_unverified';
            pill.className = 'pill pill-warn';
          }
        }
        var row = document.getElementById('lineUrlRow_' + name);
        var val = document.getElementById('lineUrl_' + name);
        if (row && val) {
          if (st.running && st.public_url) {
            val.textContent = st.public_url;
            row.hidden = false;
          } else {
            val.textContent = '';
            row.hidden = true;
          }
        }
        var err = _lineErr(st);
        var fb = document.getElementById('lineFeedback_' + name);
        if (fb && err && !st.running) {
          fb.textContent = err;
          fb.className = 'ssh-feedback is-err';
        }
      }

      function renderSshStatus(st) {
        if (!st) return;
        var d = I18N[currentLang];
        if (sshStatePill) {
          if (!st.running) {
            sshStatePill.textContent = d.ssh_state_stopped;
            sshStatePill.className = 'pill pill-idle';
          } else if (st.ready_verified) {
            var sLat = (typeof st.latency_ms === 'number') ? (' · ' + st.latency_ms + 'ms') : '';
            sshStatePill.textContent = 'ready_verified' + sLat;
            sshStatePill.className = 'pill pill-ok';
          } else {
            sshStatePill.textContent = 'starting_unverified';
            sshStatePill.className = 'pill pill-warn';
          }
        }
        if (sshKhPill) {
          sshKhPill.textContent = st.known_hosts_configured ? d.ssh_kh_pinned : d.ssh_kh_missing;
          sshKhPill.className = 'pill ' + (st.known_hosts_configured ? 'pill-ok' : 'pill-warn');
        }
        if (sshTokPill) {
          var tok = st.token || {};
          if (tok.active) {
            sshTokPill.textContent = 'TTL: ' + (tok.remaining_s || 0) + 's';
            sshTokPill.className = 'pill pill-ok mono';
          } else {
            sshTokPill.textContent = d.ssh_tok_none;
            sshTokPill.className = 'pill pill-subtle mono';
          }
        }
        if (sshProviderSelect && st.provider) {
          sshProviderSelect.value = st.provider;
          _syncCustomVpsRow();
        }
        if (sshUrlRow && sshPublicUrl) {
          if (st.running && st.public_url) {
            sshPublicUrl.textContent = st.public_url;
            sshUrlRow.hidden = false;
          } else {
            sshPublicUrl.textContent = '';
            sshUrlRow.hidden = true;
          }
        }
        var err = _lineErr(st);
        if (err && !st.running && sshFeedback && !sshFeedback.textContent) {
          setSshFeedback(err, 'err');
        }
      }

      function setSshFeedback(msg, kind) {
        if (!sshFeedback) return;
        sshFeedback.textContent = msg || '';
        sshFeedback.className = 'ssh-feedback' + (kind === 'err' ? ' is-err' : (kind === 'ok' ? ' is-ok' : ''));
      }

      function refreshSshStatus() {
        fetch('/status?format=json', { cache: 'no-store' })
          .then(function (r) { return r.json(); })
          .then(function (data) {
            if (!data) return;
            if ((data.lines && data.lines.ssh_backup)) renderSshStatus((data.lines && data.lines.ssh_backup));
            if (data.lines) {
              Object.keys(data.lines).forEach(function (k) {
                if (k !== 'ssh_backup') renderLineCard(k, data.lines[k]);
              });
            }
            var upPill = document.getElementById('upstreamPill');
            var upInput = document.getElementById('upstreamUrlInput');
            if (upPill) {
              var d = I18N[currentLang];
              upPill.textContent = data.upstream_configured ? d.up_configured : d.up_unconfigured;
              upPill.className = 'pill ' + (data.upstream_configured ? 'pill-ok' : 'pill-idle');
            }
            if (upInput && data.upstream_mcp_url && !upInput.value) {
              upInput.value = data.upstream_mcp_url;
            }
          })
          .catch(function () {});
      }

      if (sshProviderSelect) sshProviderSelect.addEventListener('change', _syncCustomVpsRow);
      if (sshCopyUrlBtn) sshCopyUrlBtn.addEventListener('click', function () { window.copyTextEl('sshPublicUrl', sshCopyUrlBtn); });
      if (sshTokRevealBtn) sshTokRevealBtn.addEventListener('click', function () { _tokRevealed = !_tokRevealed; _renderOneTimeTok(); });
      if (sshTokCopyBtn) sshTokCopyBtn.addEventListener('click', function () {
        if (!_oneTimeToken) return;
        navigator.clipboard && navigator.clipboard.writeText(_oneTimeToken).then(function () {
          var old = sshTokCopyBtn.textContent; sshTokCopyBtn.textContent = 'OK'; setTimeout(function () { sshTokCopyBtn.textContent = old; }, 1200);
        }).catch(function () {});
      });

      if (sshPinBtn) {
        sshPinBtn.addEventListener('click', function () {
          var payload = _getVpsPayload();
          payload.mode = 'preview';
          payload.provider = sshProviderSelect ? sshProviderSelect.value : 'localhost.run';
          sshPinBtn.disabled = true;
          setSshFeedback('scanning host key...', '');
          fetch('/api/ssh_backup/pin_host_key', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
            .then(function (res) {
              if (res.ok && res.data && res.data.keys && res.data.keys.length) {
                _pendingPinLines = res.data.keys.map(function (k) { return k.line; });
                if (sshPinList) {
                  sshPinList.textContent = res.data.keys.map(function (k) {
                    return k.host + ':' + k.port + ' [' + k.type + '] ' + k.fingerprint;
                  }).join('\\n');
                }
                if (sshPinPreview) sshPinPreview.hidden = false;
                setSshFeedback('Review fingerprint and confirm pin', '');
              } else {
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'keyscan failed', 'err');
              }
            })
            .catch(function () { setSshFeedback('keyscan request failed', 'err'); })
            .finally(function () { sshPinBtn.disabled = false; });
        });
      }

      if (sshPinCancelBtn) {
        sshPinCancelBtn.addEventListener('click', function () {
          _pendingPinLines = [];
          if (sshPinPreview) sshPinPreview.hidden = true;
        });
      }

      if (sshPinConfirmBtn) {
        sshPinConfirmBtn.addEventListener('click', function () {
          if (!_pendingPinLines.length) return;
          sshPinConfirmBtn.disabled = true;
          fetch('/api/ssh_backup/pin_host_key', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode: 'confirm', key_lines: _pendingPinLines })
          })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
            .then(function (res) {
              if (res.data && res.data.ssh_backup) renderSshStatus(res.data.ssh_backup);
              if (res.ok) {
                _pendingPinLines = [];
                if (sshPinPreview) sshPinPreview.hidden = true;
                setSshFeedback('Host key pinned', 'ok');
              } else {
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'pin failed', 'err');
              }
            })
            .catch(function () { setSshFeedback('pin request failed', 'err'); })
            .finally(function () { sshPinConfirmBtn.disabled = false; });
        });
      }

      if (sshStartBtn) {
        sshStartBtn.addEventListener('click', function () {
          var payload = _getVpsPayload();
          var provider = sshProviderSelect ? sshProviderSelect.value : 'localhost.run';
          payload.provider = provider;
          sshStartBtn.disabled = true;
          fetch('/api/ssh_backup/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
          })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
            .then(function (res) {
              if (res.data && res.data.ssh_backup) renderSshStatus(res.data.ssh_backup);
              if (res.ok) {
                if (res.data && res.data.ephemeral_token) {
                  _oneTimeToken = res.data.ephemeral_token;
                  _tokRevealed = false;
                  _renderOneTimeTok();
                }
                setSshFeedback('starting ' + provider + '...', '');
                _startPoll('ssh_backup');
              } else {
                _clearOneTimeTok();
                setSshFeedback((res.data && (res.data.detail || res.data.error)) || 'Start refused', 'err');
              }
            })
            .catch(function () { setSshFeedback('Request failed', 'err'); })
            .finally(function () { sshStartBtn.disabled = false; });
        });
      }

      if (sshStopBtn) {
        sshStopBtn.addEventListener('click', function () {
          _stopPoll('ssh_backup');
          sshStopBtn.disabled = true;
          fetch('/api/ssh_backup/stop', { method: 'POST' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
              _clearOneTimeTok();
              if (d && d.ssh_backup) renderSshStatus(d.ssh_backup);
              setSshFeedback('Stopped & token revoked', 'ok');
            })
            .catch(function () { setSshFeedback('Stop failed', 'err'); })
            .finally(function () { sshStopBtn.disabled = false; });
        });
      }

      if (sshRevokeBtn) {
        sshRevokeBtn.addEventListener('click', function () {
          sshRevokeBtn.disabled = true;
          fetch('/api/ssh_backup/revoke', { method: 'POST' })
            .then(function (r) { return r.json(); })
            .then(function (d) {
              _clearOneTimeTok();
              if (d && d.ssh_backup) renderSshStatus(d.ssh_backup);
              setSshFeedback(d && d.revoked ? 'Ephemeral token revoked' : 'No active token', 'ok');
            })
            .catch(function () { setSshFeedback('Revoke failed', 'err'); })
            .finally(function () { sshRevokeBtn.disabled = false; });
        });
      }

      var upSaveBtn = document.getElementById('upstreamSaveBtn');
      var upProbeBtn = document.getElementById('upstreamProbeBtn');
      var upFb = document.getElementById('upstreamFeedback');
      function _setUpFb(msg, kind) {
        if (!upFb) return;
        upFb.textContent = msg || '';
        upFb.className = 'ssh-feedback' + (kind === 'err' ? ' is-err' : (kind === 'ok' ? ' is-ok' : ''));
      }
      if (upSaveBtn) {
        upSaveBtn.addEventListener('click', function () {
          var url = ((document.getElementById('upstreamUrlInput') || {}).value || '').trim();
          upSaveBtn.disabled = true;
          fetch('/api/config/upstream', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ upstream_mcp_url: url })
          })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
            .then(function (res) {
              if (res.ok) {
                _setUpFb(res.data.configured ? ('saved: ' + res.data.upstream_mcp_url) : 'cleared', 'ok');
                refreshSshStatus();
              } else {
                _setUpFb((res.data && (res.data.detail || res.data.error)) || 'save failed', 'err');
              }
            })
            .catch(function () { _setUpFb('request failed', 'err'); })
            .finally(function () { upSaveBtn.disabled = false; });
        });
      }
      if (upProbeBtn) {
        upProbeBtn.addEventListener('click', function () {
          var url = ((document.getElementById('upstreamUrlInput') || {}).value || '').trim();
          upProbeBtn.disabled = true;
          fetch('/api/config/upstream/probe', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ upstream_mcp_url: url })
          })
            .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
            .then(function (res) {
              var d = res.data || {};
              var latStr = (typeof d.latency_ms === 'number') ? (' · ' + d.latency_ms + 'ms') : '';
              _setUpFb(d.ok ? ('reachable HTTP ' + d.status_code + latStr) : ('unreachable: ' + (d.error || 'failed')), d.ok ? 'ok' : 'err');
            })
            .catch(function () { _setUpFb('probe request failed', 'err'); })
            .finally(function () { upProbeBtn.disabled = false; });
        });
      }

      window.lineAction = function (lineName, action, btn) {
        if (btn) btn.disabled = true;
        if (action === 'stop') _stopPoll(lineName);
        var fb = document.getElementById('lineFeedback_' + lineName);
        fetch('/api/lines/' + encodeURIComponent(lineName) + '/' + encodeURIComponent(action), { method: 'POST' })
          .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, data: d }; }); })
          .then(function (res) {
            var st = (res.data && res.data.status) || {};
            renderLineCard(lineName, st);
            if (res.ok) {
              if (action === 'start') {
                if (fb) { fb.textContent = 'starting...'; fb.className = 'ssh-feedback'; }
                _startPoll(lineName);
              } else {
                if (fb) { fb.textContent = action + ': ok'; fb.className = 'ssh-feedback is-ok'; }
              }
            } else {
              if (fb) {
                fb.textContent = (res.data && (res.data.detail || res.data.error)) || 'failed';
                fb.className = 'ssh-feedback is-err';
              }
            }
          })
          .catch(function () { if (fb) { fb.textContent = 'request failed'; fb.className = 'ssh-feedback is-err'; } })
          .finally(function () { if (btn) btn.disabled = false; });
      };

      refreshSshStatus();
      applyLang(currentLang);
    })();
