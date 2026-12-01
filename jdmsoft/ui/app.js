(() => {
  'use strict';

  const token = document.querySelector('meta[name="jdm-token"]').content;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  // Used by the screenshot smoke test: a live EventSource keeps headless browsers busy.
  const NO_SSE = new URLSearchParams(location.search).has('nosse');

  const SEV_LABEL = { critical: 'Критично', high: 'Высокий', medium: 'Средний', low: 'Низкий', test: 'Тест' };
  const SEV_COLOR = { critical: '#ff5573', high: '#ff9d4d', medium: '#ffc857', low: '#7dd3fc', test: '#b9a6ff' };
  const ACTION_LABEL = { detected: 'Обнаружен', quarantined: 'В карантине', deleted: 'Удалён', ignored: 'Игнорируется', failed: 'Ошибка' };
  const CATEGORY_LABEL = {
    hacktool: 'Хакерский инструмент', backdoor: 'Бэкдор', ransomware: 'Вымогатель', suspicious: 'Подозрительное',
    webshell: 'Веб-шелл', miner: 'Майнер', infostealer: 'Кража данных', test: 'Тестовый образец',
    custom: 'Пользовательское', signature: 'Сигнатура'
  };
  const KIND_LABEL = { quick: 'Быстрая проверка', full: 'Полная проверка', custom: 'Выборочная проверка' };
  const CHECK_LABEL = { ok: 'В порядке', warn: 'Внимание', risk: 'Риск', unknown: 'Неизвестно' };

  const PAGE_META = {
    dashboard: { title: 'Обзор защиты', subtitle: 'Состояние JDM Soft на этом компьютере' },
    scan: { title: 'Проверка системы', subtitle: 'Сигнатуры, эвристика и анализ подозрительных файлов' },
    quarantine: { title: 'Карантин', subtitle: 'Изолированные объекты можно безопасно восстановить' },
    protection: { title: 'Защита в реальном времени', subtitle: 'Слежение за папками и автоматическая изоляция угроз' },
    behaviour: { title: 'Поведенческая аналитика', subtitle: 'Процессы, сетевые подключения и цепочки эксплуатации' },
    audit: { title: 'Проверка системы', subtitle: 'Defender, брандмауэр, автозагрузка, задания и hosts' },
    signatures: { title: 'База сигнатур', subtitle: 'Правила обнаружения и пользовательские сигнатуры' },
    logs: { title: 'Журнал и отчёты', subtitle: 'История проверок и событий JDM Soft' },
    settings: { title: 'Настройки', subtitle: 'Параметры сканирования и данные приложения' }
  };

  const state = {
    data: null,
    page: 'dashboard',
    scanKind: 'quick',
    scanPath: '',
    scanRunning: false,
    pollTimer: null,
    auditTimer: null,
    refreshTimer: null,
    refreshing: false,
    queuedRefresh: false,
    selected: new Set(),
    logTab: 'events',
    logsData: null,
    auditData: null,
    sigData: null,
    sigTest: null,
    sse: null,
    sseRetry: null
  };

  // ---------------------------------------------------------------- helpers
  function icon(name, cls = '') {
    return `<svg class="icon ${cls}" aria-hidden="true"><use href="#i-${name}"></use></svg>`;
  }

  const ESC_MAP = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' };
  function esc(value) {
    return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (ch) => ESC_MAP[ch]);
  }

  function fmtNum(value) {
    const number = Number(value);
    if (!Number.isFinite(number)) return '0';
    return new Intl.NumberFormat('ru-RU').format(number);
  }

  function fmtBytes(bytes) {
    const n = Number(bytes) || 0;
    if (n < 1024) return `${n} Б`;
    const units = ['КБ', 'МБ', 'ГБ', 'ТБ'];
    let value = n / 1024;
    let index = 0;
    while (value >= 1024 && index < units.length - 1) { value /= 1024; index++; }
    return `${value.toFixed(value >= 100 ? 0 : 1)} ${units[index]}`;
  }

  function fmtDuration(seconds) {
    const total = Math.max(0, Math.round(Number(seconds) || 0));
    if (total < 60) return `${total} с`;
    const minutes = Math.floor(total / 60);
    const rest = total % 60;
    if (minutes < 60) return `${minutes} мин ${rest} с`;
    const hours = Math.floor(minutes / 60);
    return `${hours} ч ${minutes % 60} мин`;
  }

  function parseDate(iso) {
    if (!iso) return null;
    const date = new Date(iso);
    return Number.isNaN(date.getTime()) ? null : date;
  }

  function fmtDate(iso) {
    const date = parseDate(iso);
    if (!date) return '—';
    return date.toLocaleString('ru-RU', { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
  }

  function fmtTime(iso) {
    const date = parseDate(iso);
    if (!date) return '';
    return date.toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
  }

  function timeAgo(iso) {
    const date = parseDate(iso);
    if (!date) return '';
    const diff = Math.max(0, Math.round((Date.now() - date.getTime()) / 1000));
    if (diff < 45) return 'только что';
    if (diff < 3600) return `${Math.round(diff / 60)} мин назад`;
    if (diff < 86400) return `${Math.round(diff / 3600)} ч назад`;
    return fmtDate(iso);
  }

  function plural(number, forms) {
    const n = Math.abs(number) % 100;
    const n1 = n % 10;
    if (n > 10 && n < 20) return forms[2];
    if (n1 > 1 && n1 < 5) return forms[1];
    if (n1 === 1) return forms[0];
    return forms[2];
  }

  function baseName(path) {
    const parts = String(path || '').split(/[\\/]/);
    return parts[parts.length - 1] || path || '';
  }

  function sevBadge(severity) {
    const key = SEV_LABEL[severity] ? severity : 'medium';
    return `<span class="badge sev-${key}">${esc(SEV_LABEL[key])}</span>`;
  }

  function actionBadge(action) {
    const key = ACTION_LABEL[action] ? action : 'detected';
    return `<span class="badge act-${key}">${esc(ACTION_LABEL[key])}</span>`;
  }

  function statusDotClass(status) {
    return status === 'ok' ? 'ok' : status === 'risk' ? 'bad' : status === 'warn' ? 'warn' : 'off';
  }

  async function api(path, options = {}) {
    const headers = { 'X-JDM-Token': token };
    let body;
    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
      body = JSON.stringify(options.body);
    }
    const response = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body,
      cache: 'no-store'
    });
    let payload;
    try {
      payload = await response.json();
    } catch (error) {
      throw new Error(`Сервер вернул некорректный ответ (${response.status}).`);
    }
    if (!response.ok || payload.ok === false) {
      throw new Error(payload.error || `Ошибка запроса (${response.status}).`);
    }
    return payload;
  }

  // ---------------------------------------------------------------- toasts / modal
  function toast(title, text = '', type = 'success') {
    const host = $('#toasts');
    if (!host) return;
    const item = document.createElement('div');
    item.className = `toast ${type}`;
    const ico = type === 'error' ? 'alert' : type === 'warn' ? 'alert' : 'check';
    item.innerHTML = `
      <div class="t-ico">${icon(ico)}</div>
      <div class="t-text"><b>${esc(title)}</b>${text ? `<p>${esc(text)}</p>` : ''}</div>
      <button class="t-close" type="button" aria-label="Закрыть">${icon('x')}</button>`;
    host.appendChild(item);
    const close = () => {
      item.classList.add('out');
      setTimeout(() => item.remove(), 300);
    };
    item.querySelector('.t-close').addEventListener('click', close);
    setTimeout(close, type === 'error' ? 8000 : 5000);
  }

  function closeModal() {
    $('#modalRoot').innerHTML = '';
  }

  function confirmDialog({ title, text, confirmText = 'Подтвердить', danger = false }) {
    return new Promise((resolve) => {
      const root = $('#modalRoot');
      root.innerHTML = `
        <div class="modal-overlay" id="modalOverlay">
          <div class="modal" role="dialog" aria-modal="true">
            <div class="modal-ico">${icon(danger ? 'alert' : 'info')}</div>
            <h3>${esc(title)}</h3>
            <p>${esc(text)}</p>
            <div class="modal-actions">
              <button class="btn btn-ghost" type="button" data-modal="cancel">Отмена</button>
              <button class="btn ${danger ? 'btn-danger' : 'btn-primary'}" type="button" data-modal="ok">${esc(confirmText)}</button>
            </div>
          </div>
        </div>`;
      const finish = (value) => { closeModal(); document.removeEventListener('keydown', onKey); resolve(value); };
      const onKey = (event) => { if (event.key === 'Escape') finish(false); };
      document.addEventListener('keydown', onKey);
      root.querySelector('#modalOverlay').addEventListener('click', (event) => {
        if (event.target.id === 'modalOverlay') finish(false);
      });
      root.querySelector('[data-modal="cancel"]').addEventListener('click', () => finish(false));
      root.querySelector('[data-modal="ok"]').addEventListener('click', () => finish(true));
    });
  }

  // ---------------------------------------------------------------- chrome
  function updateChrome() {
    const data = state.data;
    if (!data) return;
    const meta = PAGE_META[state.page] || PAGE_META.dashboard;
    $('#pageTitle').textContent = meta.title;
    $('#pageSubtitle').textContent = meta.subtitle;
    document.title = `JDM Soft — ${meta.title}`;
    $$('.nav-item').forEach((item) => item.classList.toggle('active', item.dataset.page === state.page));

    const monitor = data.monitor || {};
    const monitorChip = $('#chipMonitor');
    if (monitorChip) {
      monitorChip.className = `chip ${monitor.running ? 'ok' : 'off'}`;
      monitorChip.innerHTML = `<span class="status-dot"></span> Мониторинг: ${monitor.running ? 'вкл' : 'выкл'}`;
    }

    const audit = data.audit || {};
    const defenderStatus = audit.defender || 'unknown';
    const defenderChip = $('#chipDefender');
    if (defenderChip) {
      const label = defenderStatus === 'ok' ? 'Defender: активен'
        : defenderStatus === 'risk' ? 'Defender: отключён'
        : defenderStatus === 'warn' ? 'Defender: внимание'
        : 'Defender: н/д';
      defenderChip.className = `chip ${defenderStatus === 'ok' ? 'ok' : defenderStatus === 'risk' ? 'warn' : defenderStatus === 'warn' ? 'warn' : 'off'}`;
      defenderChip.innerHTML = `<span class="status-dot"></span> ${esc(label)}`;
    }

    const side = $('#sideStatus');
    if (side) {
      if (monitor.running) {
        side.className = 'side-status ok';
        side.innerHTML = `<span class="status-dot"></span><div><b>Мониторинг активен</b><small>Защита в реальном времени</small></div>`;
      } else {
        side.className = 'side-status warn';
        side.innerHTML = `<span class="status-dot"></span><div><b>Мониторинг выключен</b><small>Включите защиту</small></div>`;
      }
    }

    const scan = data.scan || {};
    const threats = scan.threats || [];
    const scanBadge = $('#navScanBadge');
    if (scanBadge) {
      const count = threats.filter((t) => t.action === 'detected' || t.action === 'failed').length;
      scanBadge.hidden = count === 0;
      scanBadge.textContent = String(count);
    }
    const quarantine = data.quarantine || {};
    const quarantineBadge = $('#navQuarantineBadge');
    if (quarantineBadge) {
      quarantineBadge.hidden = !quarantine.count;
      quarantineBadge.textContent = String(quarantine.count || 0);
    }
  }

  // ---------------------------------------------------------------- routing
  function renderPage() {
    if (!state.data) return;
    updateChrome();
    clearInterval(state.auditTimer);
    state.auditTimer = null;
    const renderers = {
      dashboard: renderDashboard,
      scan: renderScanPage,
      quarantine: renderQuarantinePage,
      protection: renderProtectionPage,
      behaviour: renderBehaviourPage,
      audit: renderAuditPage,
      signatures: renderSignaturesPage,
      logs: renderLogsPage,
      settings: renderSettingsPage
    };
    (renderers[state.page] || renderDashboard)();
  }

  function route() {
    const raw = (location.hash || '#dashboard').replace(/^#/, '');
    state.page = PAGE_META[raw] ? raw : 'dashboard';
    closeModal();
    renderPage();
    const main = $('.main');
    if (main) main.scrollTop = 0;
  }

  // ---------------------------------------------------------------- event feed
  function eventMeta(event) {
    const type = event.type;
    if (type === 'threat') {
      const threat = event.threat || {};
      return {
        cls: 'danger', icon: 'alert',
        text: `Угроза: ${threat.name || 'объект'}`,
        sub: `${threat.file_name || baseName(threat.path)} • ${timeAgo(event.time)}`
      };
    }
    if (type === 'scan_finished') {
      const hasThreats = (event.threats || 0) > 0;
      return {
        cls: hasThreats ? 'warn' : 'ok', icon: hasThreats ? 'alert' : 'check',
        text: event.status === 'cancelled' ? 'Проверка остановлена' : 'Проверка завершена',
        sub: `Проверено ${fmtNum(event.scanned || 0)} файлов • угроз: ${fmtNum(event.threats || 0)} • ${timeAgo(event.time)}`
      };
    }
    if (type === 'scan_started') {
      return { cls: '', icon: 'radar', text: 'Запущена проверка системы', sub: `${KIND_LABEL[event.kind] || ''} • ${timeAgo(event.time)}` };
    }
    if (type === 'monitor_state') {
      return {
        cls: event.running ? 'ok' : 'warn', icon: 'activity',
        text: event.running ? 'Мониторинг включён' : 'Мониторинг остановлен',
        sub: timeAgo(event.time)
      };
    }
    if (type === 'quarantine_changed') {
      return { cls: '', icon: 'box', text: 'Карантин обновлён', sub: timeAgo(event.time) };
    }
    if (type === 'audit_done') {
      return {
        cls: (event.issues || 0) > 0 ? 'warn' : 'ok', icon: 'pulse',
        text: `Проверка системы: ${event.score || 0}/100`,
        sub: `Замечаний: ${event.issues || 0} • ${timeAgo(event.time)}`
      };
    }
    if (type === 'threats_updated') {
      return { cls: '', icon: 'check', text: 'Действие с угрозами выполнено', sub: timeAgo(event.time) };
    }
    if (type === 'behaviour_alert') {
      const alert = event.alert || {};
      return {
        cls: 'warn', icon: 'cpu',
        text: `Поведение: ${alert.description || 'подозрительный процесс'}`,
        sub: `${alert.process || ''} • ${timeAgo(event.time)}`
      };
    }
    return { cls: '', icon: 'info', text: 'Событие JDM Soft', sub: timeAgo(event.time) };
  }

  function eventFeedHTML(events, limit = 7) {
    const list = (events || []).slice(0, limit);
    if (!list.length) return '<div class="feed-empty">Событий пока нет. Запустите проверку или включите мониторинг.</div>';
    return `<ul class="event-feed">${list.map((event) => {
      const meta = eventMeta(event);
      return `<li class="event-item">
        <div class="event-ico ${meta.cls}">${icon(meta.icon)}</div>
        <div class="event-txt"><p>${esc(meta.text)}</p><small>${esc(meta.sub)}</small></div>
      </li>`;
    }).join('')}</ul>`;
  }

  // ---------------------------------------------------------------- dashboard
  function severityCounts(threats) {
    const counts = { critical: 0, high: 0, medium: 0, low: 0, test: 0 };
    (threats || []).forEach((threat) => {
      if (counts[threat.severity] !== undefined) counts[threat.severity]++;
    });
    return counts;
  }

  function heroStatus(data) {
    const scan = data.scan || {};
    const monitor = data.monitor || {};
    const audit = data.audit || {};
    const threats = scan.threats || [];
    const active = threats.filter((t) => t.action === 'detected' || t.action === 'failed').length;
    if (scan.running) {
      return {
        cls: 'scan', title: 'Идёт проверка системы',
        text: `JDM Soft проверяет файлы: уже обработано ${fmtNum(scan.scanned || 0)}. Прогресс и найденные объекты — на странице проверки.`,
        running: true
      };
    }
    if (!monitor.running) {
      return {
        cls: 'warn', title: 'Мониторинг отключён',
        text: 'Защита в реальном времени не следит за папками. Включите её, чтобы новые угрозы изолировались автоматически.',
        running: false
      };
    }
    if (active > 0) {
      return {
        cls: 'danger', title: 'Обнаружены угрозы',
        text: `В последней проверке есть объекты, требующие решения: ${active}. Поместите их в карантин или удалите.`,
        running: false
      };
    }
    if ((audit.issues || 0) > 0) {
      return {
        cls: 'warn', title: 'Есть замечания к системе',
        text: `Проверка системы нашла ${audit.issues} ${plural(audit.issues, ['замечание', 'замечания', 'замечаний'])}. Откройте раздел проверки системы для подробностей.`,
        running: false
      };
    }
    if (threats.length > 0) {
      return {
        cls: 'ok', title: 'Угрозы изолированы',
        text: 'Обнаруженные объекты помещены в карантин или удалены. Система продолжает работать под защитой.',
        running: false
      };
    }
    return {
      cls: 'ok', title: 'Система под защитой',
      text: 'Мониторинг активен, база сигнатур загружена, критичных замечаний не найдено. Можно запустить проверку для полной уверенности.',
      running: false
    };
  }

  function historyChartHTML(history) {
    const items = (history || []).slice(0, 8).reverse();
    if (!items.length) return '<div class="chart-empty">Проверок ещё не было</div>';
    const max = Math.max(...items.map((item) => Number(item.scanned) || 0), 1);
    return `<div class="chart">${items.map((item) => {
      const scanned = Number(item.scanned) || 0;
      const height = Math.max(7, Math.round((scanned / max) * 100));
      const bad = (item.threats_total || 0) > 0;
      const date = parseDate(item.finished_at);
      const label = date ? date.toLocaleDateString('ru-RU', { day: '2-digit', month: '2-digit' }) : '';
      return `<div class="chart-col" title="${esc(`${fmtDate(item.finished_at)} — ${fmtNum(scanned)} файлов, угроз: ${item.threats_total || 0}`)}">
        <div class="chart-bar ${bad ? 'bad' : ''}" style="height:${height}%"></div>
        <span class="chart-label">${esc(label)}</span>
      </div>`;
    }).join('')}</div>`;
  }

  function renderDashboard() {
    const view = $('#view');
    const data = state.data;
    const scan = data.scan || {};
    const monitor = data.monitor || {};
    const quarantine = data.quarantine || {};
    const signatures = data.signatures || {};
    const audit = data.audit || {};
    const history = data.history || [];
    const threats = scan.threats || [];
    const counts = severityCounts(threats);
    const activeThreats = threats.filter((t) => t.action === 'detected' || t.action === 'failed').length;
    const hero = heroStatus(data);
    const lastFinished = scan.finished_at ? fmtDate(scan.finished_at) : null;
    const maxSeverity = Math.max(...Object.values(counts), 1);
    const severityRows = Object.keys(counts).map((severity) => {
      const count = counts[severity];
      return `<div class="severity-row">
        <span class="severity-label"><span class="severity-dot" style="background:${SEV_COLOR[severity]}"></span>${SEV_LABEL[severity]}</span>
        <span class="severity-count">${fmtNum(count)}</span>
        <div class="bar-track"><div class="bar-fill" style="width:${count ? Math.max(6, Math.round(count / maxSeverity * 100)) : 0}%;background:${SEV_COLOR[severity]}"></div></div>
      </div>`;
    }).join('');

    const defender = audit.defender;
    const defenderText = defender === 'ok' ? 'активен' : defender === 'risk' ? 'отключён' : defender === 'warn' ? 'внимание' : 'нет данных';

    view.innerHTML = `
      <section class="hero panel">
        <div class="hero-main">
          <div class="orb ${hero.cls}">
            ${icon('shield')}
            <span class="pulse-ring"></span>
            <span class="pulse-ring" style="animation-delay:1.4s"></span>
          </div>
          <div class="hero-copy">
            <div class="eyebrow">Статус защиты</div>
            <h2>${esc(hero.title)}</h2>
            <p class="desc">${esc(hero.text)}</p>
            <div class="hero-actions">
              ${hero.running
                ? `<a class="btn btn-primary" href="#scan">${icon('radar')} Открыть прогресс</a>
                   <button class="btn btn-ghost" data-cancel-scan type="button">${icon('stop')} Остановить</button>`
                : `<button class="btn btn-primary" data-quick type="button">${icon('search')} Быстрая проверка</button>
                   <button class="btn btn-ghost" data-full type="button">${icon('hard-drive')} Полная проверка</button>`}
            </div>
            <div class="hero-meta">
              <span>${icon('clock')}</span>
              <span>Последняя проверка: <b>${lastFinished ? esc(lastFinished) : 'ещё не проводилась'}</b></span>
              ${lastFinished ? `<span>•</span><span>${fmtNum(scan.scanned || 0)} файлов</span>` : ''}
              ${activeThreats ? `<span>•</span><span style="color:var(--danger)">${activeThreats} требуют внимания</span>` : ''}
            </div>
          </div>
        </div>
        <div class="hero-events">
          <div class="section-head"><h3>${icon('activity')} Последние события</h3><a href="#logs">Все</a></div>
          ${eventFeedHTML(data.events, 6)}
        </div>
      </section>

      <div class="stat-grid">
        <div class="panel stat-card">
          <div class="stat-top"><span class="stat-label">Проверено файлов</span><span class="stat-ico cyan">${icon('file')}</span></div>
          <div class="stat-value">${fmtNum(scan.scanned || 0)}</div>
          <div class="stat-sub">${scan.status === 'completed' ? 'в последней проверке' : scan.running ? 'проверка выполняется' : 'запустите первую проверку'}</div>
        </div>
        <div class="panel stat-card">
          <div class="stat-top"><span class="stat-label">Обнаружено угроз</span><span class="stat-ico danger">${icon('alert')}</span></div>
          <div class="stat-value">${fmtNum(threats.length)}</div>
          <div class="stat-sub">${activeThreats ? `${activeThreats} требуют решения` : threats.length ? 'все обработаны' : 'чисто'}</div>
        </div>
        <div class="panel stat-card">
          <div class="stat-top"><span class="stat-label">В карантине</span><span class="stat-ico">${icon('box')}</span></div>
          <div class="stat-value">${fmtNum(quarantine.count || 0)} <small>${quarantine.count ? fmtBytes(quarantine.size) : ''}</small></div>
          <div class="stat-sub"><a class="link" href="#quarantine">Открыть карантин</a></div>
        </div>
        <div class="panel stat-card">
          <div class="stat-top"><span class="stat-label">База сигнатур</span><span class="stat-ico violet">${icon('database')}</span></div>
          <div class="stat-value">${fmtNum(signatures.count || 0)}</div>
          <div class="stat-sub">версия ${esc(signatures.version || '—')}${signatures.custom ? ` • ${signatures.custom} своих` : ''}</div>
        </div>
      </div>

      <div class="dash-grid">
        <section class="panel">
          <div class="panel-head"><h3>${icon('alert')} Угрозы по уровням</h3><a class="link" href="#scan">Детали</a></div>
          <div class="panel-body">
            <div class="threat-total"><b>${fmtNum(threats.length)}</b><small>${plural(threats.length, ['объект', 'объекта', 'объектов'])} в последней проверке</small></div>
            ${severityRows}
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>${icon('pulse')} История проверок</h3><a class="link" href="#logs">Журнал</a></div>
          <div class="panel-body">
            ${historyChartHTML(history)}
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>${icon('shield')} Компоненты защиты</h3><a class="link" href="#protection">Настроить</a></div>
          <div class="panel-body">
            <div class="comp-list">
              <div class="comp-row"><span>Мониторинг</span><b class="tick ${monitor.running ? '' : 'off'}">${monitor.running ? 'Активен' : 'Выключен'}</b></div>
              <div class="comp-row"><span>Автокарантин</span><b class="tick ${data.settings && data.settings.auto_quarantine ? '' : 'off'}">${data.settings && data.settings.auto_quarantine ? 'Включён' : 'Выключен'}</b></div>
              <div class="comp-row"><span>Microsoft Defender</span><b class="tick ${defender === 'risk' ? 'bad' : defender === 'ok' ? '' : 'off'}">${esc(defenderText)}</b></div>
              <div class="comp-row"><span>Проверка системы</span><b class="tick ${audit.score >= 80 ? '' : audit.score ? 'off' : ''}">${audit.score ? `${audit.score}/100` : 'не проводилась'}</b></div>
              <div class="comp-row"><span>Движок</span><b class="tick">сигнатуры + эвристика</b></div>
            </div>
          </div>
        </section>
      </div>`;

    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.hasAttribute('data-quick')) startScan('quick');
      if (button.hasAttribute('data-full')) startScan('full');
      if (button.hasAttribute('data-cancel-scan')) {
        try {
          await api('/api/scan/cancel', { method: 'POST', body: {} });
          toast('Останавливаю проверку', 'Текущий файл будет дочитан, затем проверка завершится.', 'warn');
        } catch (error) { toast('Не удалось остановить', error.message, 'error'); }
      }
    };
    view.onchange = null;
    view.onsubmit = null;
  }

  // ---------------------------------------------------------------- scan page
  function scanTypesHTML(active) {
    const types = [
      { kind: 'quick', icon: 'search', title: 'Быстрая', desc: 'Загрузки, рабочий стол, документы, автозапуск и Temp' },
      { kind: 'full', icon: 'hard-drive', title: 'Полная', desc: 'Все локальные диски. Может занять несколько часов' },
      { kind: 'custom', icon: 'folder', title: 'Выборочная', desc: 'Проверить конкретную папку или файл' }
    ];
    return types.map((type) => `
      <button class="scan-type ${active === type.kind ? 'active' : ''}" data-kind="${type.kind}" type="button">
        ${icon(type.icon)}<b>${type.title}</b><small>${type.desc}</small>
      </button>`).join('');
  }

  function reportURL(scanId) {
    return `/api/report?scan=${encodeURIComponent(scanId)}&token=${encodeURIComponent(token)}`;
  }

  function scanResultsHTML(scan) {
    const threats = scan.threats || [];
    const actionable = threats.filter((t) => t.action === 'detected' || t.action === 'failed');
    const valid = new Set(actionable.map((t) => t.id));
    Array.from(state.selected).forEach((id) => { if (!valid.has(id)) state.selected.delete(id); });
    const report = scan.scan_id && !scan.running && ['completed', 'cancelled'].includes(scan.status)
      ? `<a class="btn btn-sm btn-ghost" href="${reportURL(scan.scan_id)}" target="_blank" rel="noopener">${icon('list')} Отчёт</a>`
      : '';
    let body;
    if (!threats.length) {
      const emptyTitle = scan.running ? 'Идёт проверка…' : scan.status === 'completed' ? 'Угроз не обнаружено' : 'Проверка ещё не запускалась';
      const emptyText = scan.running
        ? 'Найденные объекты будут появляться здесь по мере проверки.'
        : scan.status === 'completed'
          ? `JDM Soft проверил ${fmtNum(scan.scanned || 0)} файлов и не нашёл угроз.`
          : 'Выберите тип проверки и запустите сканирование — результаты появятся здесь.';
      body = `<div class="table-empty">
        <div class="empty-ico">${icon(scan.status === 'completed' ? 'check' : 'radar')}</div>
        <h3>${emptyTitle}</h3><p>${emptyText}</p>
      </div>`;
    } else {
      body = `<div class="table-wrap"><table class="data-table">
        <thead><tr>
          <th style="width:34px"><input class="checkbox" type="checkbox" id="selectAll" aria-label="Выбрать все"></th>
          <th>Угроза</th><th>Файл</th><th>Движок</th><th>Статус</th><th></th>
        </tr></thead>
        <tbody>${threats.slice(0, 300).map((threat) => {
          const canAct = threat.action === 'detected' || threat.action === 'failed';
          return `<tr>
            <td><input class="checkbox" type="checkbox" data-select-threat="${esc(threat.id)}" ${canAct ? '' : 'disabled'} ${state.selected.has(threat.id) ? 'checked' : ''} aria-label="Выбрать объект"></td>
            <td><div>${sevBadge(threat.severity)}</div>
              <div class="cell-main" style="margin-top:5px">${esc(threat.name)}</div>
              <div class="cell-sub">${esc(threat.description)}</div></td>
            <td class="file-cell"><div class="name">${esc(threat.file_name || baseName(threat.path))}</div>
              <div class="path">${esc(threat.path)}</div></td>
            <td><span class="badge plain">${esc(threat.engine || 'Эвристика')}</span>
              <div class="cell-sub">${esc(CATEGORY_LABEL[threat.category] || threat.category || '')}</div></td>
            <td>${actionBadge(threat.action)}${threat.error ? `<div class="cell-sub">${esc(threat.error)}</div>` : ''}</td>
            <td><div class="row-actions">
              ${canAct ? `
                <button class="mini-btn" data-threat-act="quarantine" data-id="${esc(threat.id)}" title="Поместить в карантин" type="button">${icon('box')}</button>
                <button class="mini-btn" data-threat-act="ignore" data-id="${esc(threat.id)}" title="Игнорировать" type="button">${icon('x')}</button>
                <button class="mini-btn danger" data-threat-act="delete" data-id="${esc(threat.id)}" title="Удалить безвозвратно" type="button">${icon('trash')}</button>` : ''}
            </div></td>
          </tr>`;
        }).join('')}</tbody>
      </table></div>
      ${threats.length > 300 ? `<div class="cell-sub" style="padding:10px 16px">Показаны первые 300 из ${fmtNum(threats.length)} объектов.</div>` : ''}`;
    }
    return `
      <div class="results-toolbar">
        <div class="left">
          <h3>Результаты</h3><span class="count" id="selectionCount">${fmtNum(threats.length)} ${plural(threats.length, ['объект', 'объекта', 'объектов'])}</span>
          <label class="select-all"><input class="checkbox" type="checkbox" id="selectAllTop" aria-label="Выбрать все"> Выбрать все</label>
        </div>
        <div class="bulk-actions">
          <button class="btn btn-sm" data-bulk="quarantine" type="button" ${state.selected.size ? '' : 'disabled'}>${icon('box')} В карантин</button>
          <button class="btn btn-sm" data-bulk="ignore" type="button" ${state.selected.size ? '' : 'disabled'}>${icon('x')} Игнорировать</button>
          <button class="btn btn-sm btn-danger" data-bulk="delete" type="button" ${state.selected.size ? '' : 'disabled'}>${icon('trash')} Удалить</button>
          ${report}
        </div>
      </div>${body}`;
  }

  function renderScanPage() {
    const view = $('#view');
    const data = state.data;
    const scan = data.scan || {};
    const running = !!scan.running;
    state.scanRunning = running;
    if (running && scan.kind) state.scanKind = scan.kind;
    if (!state.scanPath && scan.kind === 'custom' && scan.path) state.scanPath = scan.path;
    const kind = state.scanKind;
    const total = scan.total;
    let percent = 0;
    if (running) percent = total ? Math.min(99, Math.round((scan.scanned || 0) / total * 100)) : null;
    else if (['completed', 'cancelled'].includes(scan.status)) percent = 100;
    const interval = scan.interval;
    const elapsed = scan.elapsed || scan.duration || 0;
    let stateTitle = 'Готово к проверке';
    let stateDesc = 'Выберите область и запустите сканирование.';
    if (running) {
      stateTitle = 'Идёт проверка…';
      stateDesc = `${KIND_LABEL[scan.kind] || 'Проверка'} • прошло ${fmtDuration(elapsed)}`;
    } else if (scan.status === 'completed') {
      stateTitle = 'Проверка завершена';
      stateDesc = `${fmtNum(scan.scanned || 0)} файлов за ${fmtDuration(scan.duration)}`;
    } else if (scan.status === 'cancelled') {
      stateTitle = 'Проверка остановлена';
      stateDesc = `Успели проверить ${fmtNum(scan.scanned || 0)} файлов за ${fmtDuration(scan.duration)}`;
    } else if (scan.status === 'error') {
      stateTitle = 'Ошибка проверки';
      stateDesc = scan.error || 'Подробности в журнале.';
    }

    view.innerHTML = `
      <div class="scan-layout">
        <section class="panel scan-control">
          <div class="section-head"><h3>${icon('radar')} Параметры проверки</h3><span class="eyebrow">${running ? 'выполняется' : 'готово'}</span></div>
          <div class="scan-types">${scanTypesHTML(kind)}</div>
          <div class="custom-path ${kind === 'custom' ? '' : 'hidden'}" id="customPathRow">
            <div class="field"><input id="customPath" type="text" spellcheck="false" placeholder="C:\\Users\\...\\Downloads" value="${esc(state.scanPath)}"></div>
            <button class="btn" data-browse-path type="button">${icon('folder')} Обзор</button>
          </div>
          <div class="scan-actions">
            <button class="btn btn-primary btn-lg" id="startScanBtn" type="button" ${running ? 'disabled' : ''}>${icon('play')} ${running ? 'Проверка идёт' : 'Начать проверку'}</button>
            ${running ? `<button class="btn btn-danger" id="cancelScanBtn" type="button">${icon('stop')} Остановить</button>` : ''}
            <span class="scan-hint">${kind === 'full' ? 'Полная проверка читает все диски и может занять часы.' : kind === 'quick' ? 'Быстрая проверка обычно занимает несколько минут.' : 'Можно указать папку или отдельный файл.'}</span>
          </div>
        </section>
        <section class="panel scan-progress">
          <div class="scan-visual">
            <div class="radar ${running ? '' : 'idle'}" id="scanRadar"></div>
            <div>
              <h3 id="scanStateTitle">${esc(stateTitle)}</h3>
              <p id="scanStateDesc">${esc(stateDesc)}</p>
            </div>
          </div>
          <div class="progress-track"><div class="progress-fill ${percent === null ? 'indeterminate' : ''}" id="scanBar" style="width:${percent === null ? 35 : percent}%"></div></div>
          <div class="progress-meta">
            <div class="progress-stat"><small>Проверено файлов</small><b id="scanScanned">${fmtNum(scan.scanned || 0)}</b></div>
            <div class="progress-stat"><small>Найдено угроз</small><b id="scanThreats">${fmtNum((scan.threats || []).length)}</b></div>
            <div class="progress-stat"><small>Скорость</small><b id="scanSpeed">${running ? `${fmtNum(scan.speed || 0)} /с` : '—'}</b></div>
          </div>
          <div class="current-file" id="scanCurrent">${running && scan.current ? `Сейчас: ${esc(scan.current)}` : `Ошибок: ${fmtNum(scan.errors || 0)} • пропущено: ${fmtNum(scan.skipped || 0)}`}</div>
        </section>
      </div>
      <div class="panel results" id="scanResults">${scanResultsHTML(scan)}</div>`;

    state.lastRenderedThreatCount = (scan.threats || []).length;
    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (button) {
        if (button.dataset.kind) {
          if (running) return;
          state.scanKind = button.dataset.kind;
          $$('.scan-type', view).forEach((card) => card.classList.toggle('active', card.dataset.kind === state.scanKind));
          $('#customPathRow').classList.toggle('hidden', state.scanKind !== 'custom');
          const hint = $('.scan-hint', view);
          if (hint) hint.textContent = state.scanKind === 'full' ? 'Полная проверка читает все диски и может занять часы.'
            : state.scanKind === 'quick' ? 'Быстрая проверка обычно занимает несколько минут.'
            : 'Можно указать папку или отдельный файл.';
          return;
        }
        if (button.hasAttribute('data-browse-path')) {
          button.disabled = true;
          try {
            const res = await api('/api/browse', { method: 'POST', body: { kind: 'folder' } });
            if (res.path) {
              state.scanPath = res.path;
              const input = $('#customPath');
              if (input) input.value = res.path;
            }
          } catch (error) { toast('Не удалось выбрать папку', error.message, 'error'); }
          finally { button.disabled = false; }
          return;
        }
        if (button.id === 'startScanBtn') {
          const path = ($('#customPath') || {}).value || state.scanPath;
          startScan(state.scanKind, path);
          return;
        }
        if (button.id === 'cancelScanBtn') {
          try {
            await api('/api/scan/cancel', { method: 'POST', body: {} });
            toast('Останавливаю проверку', 'Это может занять несколько секунд.', 'warn');
          } catch (error) { toast('Не удалось остановить', error.message, 'error'); }
          return;
        }
        const threatAct = button.dataset.threatAct;
        if (threatAct) {
          await threatAction([button.dataset.id], threatAct);
          return;
        }
        const bulk = button.dataset.bulk;
        if (bulk) {
          await threatAction(Array.from(state.selected), bulk);
          return;
        }
      }
    };
    view.onchange = (event) => {
      const target = event.target;
      if (target.id === 'selectAll' || target.id === 'selectAllTop') {
        const boxes = $$('[data-select-threat]', view).filter((box) => !box.disabled);
        state.selected.clear();
        if (target.checked) boxes.forEach((box) => state.selected.add(box.dataset.selectThreat));
        syncSelection(view);
        return;
      }
      if (target.matches('[data-select-threat]')) {
        if (target.checked) state.selected.add(target.dataset.selectThreat);
        else state.selected.delete(target.dataset.selectThreat);
        syncSelection(view);
      }
    };
    view.oninput = (event) => {
      if (event.target.id === 'customPath') state.scanPath = event.target.value;
    };
    view.onsubmit = null;
  }

  function syncSelection(view = $('#view')) {
    const boxes = $$('[data-select-threat]', view).filter((box) => !box.disabled);
    boxes.forEach((box) => { box.checked = state.selected.has(box.dataset.selectThreat); });
    const all = boxes.length > 0 && boxes.every((box) => state.selected.has(box.dataset.selectThreat));
    const selectAll = $('#selectAll', view);
    const selectAllTop = $('#selectAllTop', view);
    [selectAll, selectAllTop].forEach((box) => {
      if (!box) return;
      box.checked = all;
      box.indeterminate = !all && boxes.some((item) => state.selected.has(item.dataset.selectThreat));
    });
    $$('[data-bulk]', view).forEach((button) => {
      button.disabled = state.selected.size === 0;
    });
    $$('.data-table tbody tr', view).forEach((row) => {
      const box = $('[data-select-threat]', row);
      if (box) row.style.background = box.checked ? 'rgba(200,255,69,.045)' : '';
    });
  }

  async function startScan(kind, path = '') {
    if (state.scanRunning) {
      toast('Проверка уже идёт', 'Дождитесь завершения или остановите текущую.', 'warn');
      return;
    }
    if (kind === 'custom') {
      const target = String(path || '').trim().replace(/^"|"$/g, '');
      if (!target) {
        toast('Укажите путь', 'Введите папку или файл для проверки либо выберите через «Обзор».', 'warn');
        return;
      }
      state.scanPath = target;
    }
    if (kind === 'full') {
      const ok = await confirmDialog({
        title: 'Запустить полную проверку?',
        text: 'Будут проверены все локальные диски. Это может занять от нескольких десятков минут до нескольких часов и нагрузить систему.',
        confirmText: 'Запустить'
      });
      if (!ok) return;
    }
    try {
      const response = await api('/api/scan/start', {
        method: 'POST',
        body: { kind, path: kind === 'custom' ? state.scanPath : null }
      });
      state.data.scan = response.scan;
      state.scanKind = kind;
      state.scanRunning = true;
      state.selected.clear();
      if (state.page !== 'scan') location.hash = '#scan';
      else renderPage();
      ensureScanPolling();
      toast('Проверка запущена', kind === 'full' ? 'Полная проверка может занять длительное время.' : 'Прогресс отображается в реальном времени.', 'success');
    } catch (error) {
      toast('Не удалось запустить проверку', error.message, 'error');
    }
  }

  function ensureScanPolling() {
    if (state.pollTimer) return;
    state.pollTimer = setInterval(pollScan, 900);
    pollScan();
  }

  async function pollScan() {
    if (!state.scanRunning || !state.data) {
      if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
      return;
    }
    try {
      const response = await api('/api/scan/status');
      const scan = response.scan;
      state.data.scan = scan;
      if (state.page === 'scan') updateScanLive(scan);
      if (!scan.running) {
        state.scanRunning = false;
        if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
        await refreshAll(false);
        if (['scan', 'dashboard', 'quarantine'].includes(state.page)) renderPage();
      }
    } catch (error) {
      console.warn('scan poll failed', error);
    }
  }

  function updateScanLive(scan) {
    if (!scan) return;
    const running = !!scan.running;
    const bar = $('#scanBar');
    if (bar) {
      if (running && !scan.total) {
        bar.classList.add('indeterminate');
        bar.style.width = '35%';
      } else {
        bar.classList.remove('indeterminate');
        const percent = running
          ? (scan.total ? Math.min(99, Math.round((scan.scanned || 0) / scan.total * 100)) : 40)
          : 100;
        bar.style.width = `${percent}%`;
      }
    }
    const scanned = $('#scanScanned');
    if (scanned) scanned.textContent = fmtNum(scan.scanned || 0);
    const threats = $('#scanThreats');
    if (threats) threats.textContent = fmtNum((scan.threats || []).length);
    const speed = $('#scanSpeed');
    if (speed) speed.textContent = running ? `${fmtNum(scan.speed || 0)} /с` : '—';
    const current = $('#scanCurrent');
    if (current) {
      current.textContent = running
        ? (scan.current ? `Сейчас: ${scan.current}` : 'Сканирование…')
        : `Ошибок: ${fmtNum(scan.errors || 0)} • пропущено: ${fmtNum(scan.skipped || 0)}`;
    }
    if (running) {
      const title = $('#scanStateTitle');
      if (title) title.textContent = 'Идёт проверка…';
      const desc = $('#scanStateDesc');
      if (desc) desc.textContent = `${KIND_LABEL[scan.kind] || 'Проверка'} • прошло ${fmtDuration(scan.elapsed || 0)}`;
      const radar = $('#scanRadar');
      if (radar) radar.classList.remove('idle');
    }
    const count = (scan.threats || []).length;
    if (count !== state.lastRenderedThreatCount) {
      const container = $('#scanResults');
      if (container) container.innerHTML = scanResultsHTML(scan);
      state.lastRenderedThreatCount = count;
      syncSelection();
    }
  }

  async function threatAction(ids, action) {
    const cleanIds = (ids || []).filter(Boolean);
    if (!cleanIds.length) {
      toast('Ничего не выбрано', 'Отметьте объекты в таблице результатов.', 'warn');
      return;
    }
    if (action === 'delete') {
      const ok = await confirmDialog({
        title: 'Удалить безвозвратно?',
        text: `Будет удалено объектов: ${cleanIds.length}. Восстановить их после удаления нельзя — при сомнениях используйте карантин.`,
        confirmText: 'Удалить',
        danger: true
      });
      if (!ok) return;
    }
    try {
      const response = await api('/api/threats/action', { method: 'POST', body: { ids: cleanIds, action } });
      state.selected.clear();
      const labels = { quarantine: 'помещено в карантин', delete: 'удалено', ignore: 'игнорируется' };
      if (response.updated) {
        toast('Готово', `${response.updated} ${plural(response.updated, ['объект', 'объекта', 'объектов'])} ${labels[action] || 'обработано'}.`, 'success');
      }
      if (response.failed) {
        toast('Часть объектов не обработана', (response.messages || []).join('; ') || 'Проверьте журнал.', 'error');
      }
      await refreshAll(false);
      if (['scan', 'dashboard', 'quarantine'].includes(state.page)) renderPage();
    } catch (error) {
      toast('Действие не выполнено', error.message, 'error');
    }
  }

  // ---------------------------------------------------------------- quarantine
  function loaderPanel(text) {
    return `<div class="panel empty-state">
      <div class="empty-ico"><div class="radar" style="width:64px;height:64px"></div></div>
      <h3>${esc(text)}</h3><p>Пожалуйста, подождите.</p>
    </div>`;
  }

  async function renderQuarantinePage() {
    const view = $('#view');
    view.innerHTML = loaderPanel('Загружается карантин…');
    view.onclick = null;
    view.onchange = null;
    view.onsubmit = null;
    try {
      const response = await api('/api/quarantine');
      if (state.page !== 'quarantine') return;
      drawQuarantine(response);
    } catch (error) {
      view.innerHTML = `<div class="panel empty-state"><div class="empty-ico">${icon('alert')}</div><h3>Не удалось загрузить карантин</h3><p>${esc(error.message)}</p><button class="btn" id="retryQuarantine" type="button">Повторить</button></div>`;
      const retry = $('#retryQuarantine');
      if (retry) retry.onclick = () => renderQuarantinePage();
    }
  }

  function drawQuarantine(response) {
    const view = $('#view');
    const items = response.items || [];
    const stats = response.stats || { count: 0, size: 0 };
    view.innerHTML = `
      <div class="q-head">
        <div class="q-stats">
          <span class="q-stat">Объектов<b>${fmtNum(stats.count)}</b></span>
          <span class="q-stat">Объём<b>${fmtBytes(stats.size)}</b></span>
          <span class="q-stat">Хранилище<b>XOR-обфускация</b></span>
        </div>
        <span class="badge plain">${icon('lock')} файлы не могут быть запущены</span>
      </div>
      <section class="panel">
        ${items.length ? `<div class="table-wrap"><table class="data-table">
          <thead><tr><th>Файл</th><th>Обнаружение</th><th>Дата</th><th>Размер</th><th></th></tr></thead>
          <tbody>${items.map((item) => `<tr>
            <td class="file-cell"><div class="name">${esc(item.file_name)}</div><div class="path">${esc(item.original_path)}</div></td>
            <td>${sevBadge(item.severity)}<div class="cell-main" style="margin-top:5px">${esc(item.threat_name)}</div><div class="cell-sub">${esc(item.description)}</div></td>
            <td class="nowrap"><span class="cell-main">${esc(fmtDate(item.quarantined_at))}</span><div class="cell-sub">${esc(timeAgo(item.quarantined_at))}</div></td>
            <td class="nowrap">${fmtBytes(item.size)}</td>
            <td><div class="row-actions">
              <button class="mini-btn" data-q-act="restore" data-id="${esc(item.id)}" title="Восстановить файл" type="button">${icon('restore')}</button>
              <button class="mini-btn danger" data-q-act="delete" data-id="${esc(item.id)}" title="Удалить безвозвратно" type="button">${icon('trash')}</button>
            </div></td>
          </tr>`).join('')}</tbody>
        </table></div>` : `<div class="table-empty">
          <div class="empty-ico">${icon('box')}</div>
          <h3>Карантин пуст</h3>
          <p>Изолированные объекты появятся здесь. Файлы хранятся в обфусцированном виде и не могут быть случайно запущены.</p>
        </div>`}
      </section>`;

    view.onclick = async (event) => {
      const button = event.target.closest('[data-q-act]');
      if (!button) return;
      const id = button.dataset.id;
      const action = button.dataset.qAct;
      if (action === 'delete') {
        const ok = await confirmDialog({
          title: 'Удалить из карантина?',
          text: 'Файл будет удалён безвозвратно. Если это важный документ, сначала восстановите его.',
          confirmText: 'Удалить',
          danger: true
        });
        if (!ok) return;
      }
      button.disabled = true;
      try {
        const result = await api(`/api/quarantine/${action}`, { method: 'POST', body: { id } });
        if (action === 'restore') {
          toast('Файл восстановлен', result.restored_to || '', 'success');
        } else {
          toast('Удалено из карантина', '', 'success');
        }
        await refreshAll(false);
        renderQuarantinePage();
      } catch (error) {
        button.disabled = false;
        toast('Не удалось выполнить действие', error.message, 'error');
      }
    };
    view.onchange = null;
    view.onsubmit = null;
  }

  // ---------------------------------------------------------------- protection
  function renderBehaviourPage() {
    const view = $('#view');
    const behaviour = state.data.behaviour || {};
    const events = behaviour.events || [];
    const connections = behaviour.connections || [];
    view.innerHTML = `
      <div class="protect-grid">
        <section class="panel master-card" style="grid-column:1/-1">
          <div class="orb ${behaviour.running ? '' : 'warn'}">${icon(behaviour.running ? 'cpu' : 'eye-off')}<span class="pulse-ring"></span></div>
          <div class="master-copy"><div class="eyebrow">Пользовательский режим</div>
            <h2>${behaviour.running ? 'Аналитика активна' : 'Аналитика недоступна'}</h2>
            <p>Анализирует новые процессы и активные TCP-подключения. Опасные цепочки отмечаются для проверки, но процессы не завершаются автоматически.</p>
            <div class="master-row"><span class="badge plain">Процессов: <b>${fmtNum(behaviour.process_count || 0)}</b></span><span class="badge plain">Подключений: <b>${fmtNum(connections.length)}</b></span><span class="badge plain">Последняя проверка: <b>${esc(timeAgo(behaviour.last_cycle) || 'ожидание')}</b></span></div>
          </div>
        </section>
        <section class="panel"><div class="panel-head"><h3>${icon('alert')} Поведенческие сигналы</h3><span class="badge plain">${fmtNum(events.length)}</span></div><div class="panel-body">
          ${events.length ? `<div class="detection-list">${events.map((item) => `<div class="detection-item">${sevBadge(item.severity)}<div class="d-info"><b>${esc(item.description)}</b><small>${esc(item.process)} · PID ${esc(item.pid)} · родитель: ${esc(item.parent)}</small><small>${esc(item.command || 'командная строка недоступна')}</small></div></div>`).join('')}</div>` : '<div class="feed-empty">Подозрительных цепочек пока нет.</div>'}
        </div></section>
        <section class="panel"><div class="panel-head"><h3>${icon('activity')} Активные соединения</h3><span class="badge plain">${fmtNum(connections.length)}</span></div><div class="panel-body">
          ${connections.length ? `<div class="detection-list">${connections.slice(0, 35).map((item) => `<div class="folder-item"><span>PID ${esc(item.pid)} · ${esc(item.local)} → ${esc(item.remote)}</span></div>`).join('')}</div>` : '<div class="feed-empty">Активных TCP-соединений не обнаружено.</div>'}
        </div></section>
        <section class="panel" style="grid-column:1/-1"><div class="panel-head"><h3>${icon('lock')} Изолированная проверка файла</h3></div><div class="panel-body">
          <p class="muted" style="font-size:13px;margin-bottom:14px">Файл будет открыт в Windows Sandbox в папке только для чтения. Он не запускается автоматически — запуск остаётся за вами.</p>
          <button class="btn btn-sm btn-ghost" id="sandboxBtn" type="button">${icon('box')} Открыть файл в Windows Sandbox</button>
          ${state.data.app && state.data.app.sandbox_available === false ? '<div class="note-box" style="margin-top:14px">' + icon('alert') + '<div>Песочница Windows не установлена. Включите её в «Компоненты Windows», если она поддерживается системой.</div></div>' : ''}
          <div class="note-box info" style="margin-top:14px">${icon('info')}<div>Это безопасный user-mode модуль: он не устанавливает неподписанный драйвер, не внедряется в чужие процессы и не запускает файлы автоматически. Отдельный kernel-драйвер требует сертифицированной подписи Microsoft.</div></div>
        </div></section>
      </div>`;
    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (!button || button.id !== 'sandboxBtn') return;
      button.disabled = true;
      try {
        const picked = await api('/api/browse', { method: 'POST', body: { kind: 'file' } });
        if (!picked.path) return;
        await api('/api/sandbox/launch', { method: 'POST', body: { path: picked.path } });
        toast('Песочница запускается', 'Файл доступен только для чтения в C:\\JDM-Sample.', 'success');
      } catch (error) {
        toast('Не удалось открыть песочницу', error.message, 'error');
      } finally {
        button.disabled = false;
      }
    };
    view.onchange = null; view.onsubmit = null;
  }

  function renderProtectionPage() {
    const view = $('#view');
    const data = state.data;
    const monitor = data.monitor || {};
    const settings = data.settings || {};
    const detections = monitor.detections || [];
    const folders = settings.watch_folders || [];
    const exclusions = (settings.exclusions || []).join('\n');

    view.innerHTML = `
      <div class="protect-grid">
        <section class="panel master-card" style="grid-column:1/-1">
          <div class="orb ${monitor.running ? '' : 'warn'}">${icon(monitor.running ? 'shield' : 'eye-off')}<span class="pulse-ring"></span></div>
          <div class="master-copy">
            <div class="eyebrow">Защита в реальном времени</div>
            <h2>${monitor.running ? 'Мониторинг активен' : 'Мониторинг выключен'}</h2>
            <p>${monitor.running
              ? 'JDM Soft следит за выбранными папками и проверяет новые исполняемые файлы, скрипты и документы. Опасные объекты изолируются автоматически.'
              : 'Без мониторинга новые угрозы не будут обнаружены до запуска ручной проверки. Включите защиту, чтобы закрыть эту брешь.'}</p>
            <div class="master-row">
              <label class="switch"><input type="checkbox" id="monitorMaster" ${monitor.running ? 'checked' : ''}><i></i></label>
              <div>
                <b style="font-size:12px">${monitor.running ? 'Защита включена' : 'Защита отключена'}</b>
                <div class="cell-sub">Интервал опроса: ${Math.round(monitor.interval || 4)} с • папок: ${folders.length}</div>
              </div>
              <span class="badge plain" style="margin-left:auto">Проверено файлов: <b style="color:var(--text);margin-left:4px">${fmtNum(monitor.scanned || 0)}</b></span>
              <span class="badge plain">Угроз: <b style="color:var(--text);margin-left:4px">${fmtNum(monitor.threats_found || 0)}</b></span>
            </div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h3>${icon('settings')} Поведение защиты</h3></div>
          <div class="panel-body">
            <div class="toggle-row">
              <div><b>Автоматический карантин</b><small>Изолировать файлы с высоким уровнем опасности без подтверждения.</small></div>
              <label class="switch small"><input type="checkbox" data-setting="auto_quarantine" ${settings.auto_quarantine ? 'checked' : ''}><i></i></label>
            </div>
            <div class="toggle-row">
              <div><b>Уведомления</b><small>Звуковой сигнал и всплывающее сообщение при обнаружении угрозы.</small></div>
              <label class="switch small"><input type="checkbox" data-setting="notifications" ${settings.notifications ? 'checked' : ''}><i></i></label>
            </div>
            <div class="toggle-row">
              <div><b>Только подтверждённые угрозы</b><small>Тревоги и карантин только для точных сигнатур и хэшей. Эвристика продолжает анализ, но не создаёт ложных срабатываний.</small></div>
              <label class="switch small"><input type="checkbox" data-setting="verified_only" ${settings.verified_only !== false ? 'checked' : ''}><i></i></label>
            </div>
            <div class="toggle-row">
              <div><b>Что проверять</b><small>Только рискованные типы файлов или все новые файлы в папках.</small></div>
              <select class="input" id="monitorMode" style="width:170px">
                <option value="risky" ${settings.monitor_mode !== 'all' ? 'selected' : ''}>Рискованные типы</option>
                <option value="all" ${settings.monitor_mode === 'all' ? 'selected' : ''}>Все новые файлы</option>
              </select>
            </div>
            <div class="note-box info" style="margin-top:14px">${icon('info')}<div>Мониторинг работает в пользовательском режиме и не заменяет драйверный антивирус. Для максимальной защиты оставьте Microsoft Defender включённым.</div></div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-head"><h3>${icon('folder')} Отслеживаемые папки</h3><button class="btn btn-sm" data-add-folder type="button">${icon('plus')} Добавить</button></div>
          <div class="panel-body">
            <div class="folder-list">
              ${folders.length ? folders.map((folder, index) => `<div class="folder-item">${icon('folder')}<span>${esc(folder)}</span><button data-remove-folder="${index}" title="Убрать из мониторинга" type="button">${icon('x')}</button></div>`).join('')
                : '<div class="feed-empty">Папки не выбраны. Добавьте хотя бы одну для работы мониторинга.</div>'}
            </div>
            <div class="field" style="margin-top:16px">
              <label>Доверенные файлы и папки (по одному пути в строке)</label>
              <textarea id="exclusionsInput" placeholder="C:\\Tools\\zapret-discord">${esc(exclusions)}</textarea>
              <small class="field-help">Исключение применяется только к указанному файлу или папке с вложениями. Название программы само по себе ничего не исключает.</small>
            </div>
            <div class="btn-row" style="margin-top:10px">
              <button class="btn btn-sm" id="saveExclusions" type="button">${icon('check')} Сохранить доверенные пути</button>
            </div>
          </div>
        </section>

        <section class="panel" style="grid-column:1/-1">
          <div class="panel-head"><h3>${icon('alert')} Обнаружения мониторинга</h3><span class="badge plain">${fmtNum(detections.length)} записей</span></div>
          <div class="panel-body">
            ${detections.length ? `<div class="detection-list">${detections.map((item) => `
              <div class="detection-item">
                ${sevBadge(item.severity)}
                <div class="d-info">
                  <b>${esc(item.name)} — ${esc(item.file_name || baseName(item.path))}</b>
                  <small>${esc(item.path)}</small>
                  <small>${esc(timeAgo(item.detected_at))} • ${esc(ACTION_LABEL[item.action] || item.action)}</small>
                </div>
              </div>`).join('')}</div>`
              : '<div class="feed-empty">Пока ничего не обнаружено. Мониторинг проверяет новые файлы в фоне.</div>'}
          </div>
        </section>
      </div>`;

    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.hasAttribute('data-add-folder')) {
        button.disabled = true;
        try {
          const res = await api('/api/browse', { method: 'POST', body: { kind: 'folder' } });
          if (res.path && !folders.includes(res.path)) {
            const next = [...folders, res.path];
            await saveSettings({ watch_folders: next }, 'Папка добавлена в мониторинг.');
            renderPage();
          }
        } catch (error) { toast('Не удалось добавить папку', error.message, 'error'); }
        finally { button.disabled = false; }
        return;
      }
      if (button.dataset.removeFolder !== undefined) {
        const index = Number(button.dataset.removeFolder);
        const next = folders.filter((_, i) => i !== index);
        try {
          await saveSettings({ watch_folders: next }, 'Папка убрана из мониторинга.');
          renderPage();
        } catch (error) { toast('Не удалось изменить список', error.message, 'error'); }
        return;
      }
      if (button.id === 'saveExclusions') {
        const value = ($('#exclusionsInput') || {}).value || '';
        const list = value.split(/\r?\n/).map((item) => item.trim()).filter(Boolean);
        try {
          await saveSettings({ exclusions: list }, 'Доверенные пути сохранены.');
          renderPage();
        } catch (error) { toast('Не удалось сохранить', error.message, 'error'); }
      }
    };

    view.onchange = async (event) => {
      const target = event.target;
      if (target.id === 'monitorMaster') {
        const enabled = target.checked;
        target.disabled = true;
        try {
          const res = await api('/api/monitor/toggle', { method: 'POST', body: { enabled } });
          state.data.monitor = res.monitor;
          state.data.settings = res.settings;
          updateChrome();
          toast(enabled ? 'Мониторинг включён' : 'Мониторинг выключен', enabled ? 'JDM Soft следит за папками в реальном времени.' : 'Защита в реальном времени остановлена.', enabled ? 'success' : 'warn');
          renderPage();
        } catch (error) {
          target.checked = !enabled;
          target.disabled = false;
          toast('Не удалось переключить мониторинг', error.message, 'error');
        }
        return;
      }
      if (target.dataset.setting) {
        const key = target.dataset.setting;
        const value = target.checked;
        try {
          await saveSettings({ [key]: value });
        } catch (error) {
          target.checked = !value;
          toast('Не удалось сохранить', error.message, 'error');
        }
        return;
      }
      if (target.id === 'monitorMode') {
        try {
          await saveSettings({ monitor_mode: target.value }, 'Режим мониторинга обновлён.');
        } catch (error) { toast('Не удалось сохранить', error.message, 'error'); }
      }
    };
    view.onsubmit = null;
    view.oninput = null;
  }

  async function saveSettings(patch, successMessage = '') {
    const response = await api('/api/settings', { method: 'POST', body: patch });
    state.data.settings = response.settings;
    state.data.monitor = response.monitor;
    updateChrome();
    if (response.monitor_error) toast('Мониторинг', response.monitor_error, 'warn');
    if (successMessage) toast('Настройки сохранены', successMessage, 'success');
    return response;
  }

  // ---------------------------------------------------------------- audit
  async function renderAuditPage() {
    const view = $('#view');
    view.innerHTML = loaderPanel('Проверяется состояние системы…');
    view.onclick = null;
    view.onchange = null;
    view.onsubmit = null;
    try {
      const response = await api('/api/audit');
      if (state.page !== 'audit') return;
      state.auditData = response;
      drawAudit(response);
      if (response.running) startAuditPolling();
    } catch (error) {
      view.innerHTML = `<div class="panel empty-state"><div class="empty-ico">${icon('alert')}</div><h3>Не удалось выполнить проверку</h3><p>${esc(error.message)}</p></div>`;
    }
  }

  function drawAudit(status) {
    const view = $('#view');
    if (status.running) {
      view.innerHTML = `<div class="panel empty-state">
        <div class="empty-ico"><div class="radar" style="width:64px;height:64px"></div></div>
        <h3>Проверка системы выполняется…</h3>
        <p>Опрашиваем Microsoft Defender, брандмауэр, автозагрузку, планировщик заданий и файл hosts. Это может занять до минуты.</p>
      </div>`;
      return;
    }
    const result = status.result;
    if (!result) {
      view.innerHTML = `<div class="panel empty-state">
        <div class="empty-ico">${icon('pulse')}</div>
        <h3>Проверка системы ещё не выполнялась</h3>
        <p>JDM Soft проверит ключевые настройки Windows: защиту Defender, брандмауэр, UAC, автозагрузку, планировщик и hosts.</p>
        <button class="btn btn-primary" id="runAuditBtn" type="button">${icon('play')} Проверить сейчас</button>
      </div>`;
      bindAuditActions(view);
      return;
    }
    const score = Number(result.score) || 0;
    const color = score >= 80 ? 'var(--lime)' : score >= 50 ? 'var(--warn)' : 'var(--danger)';
    const checks = result.checks || [];
    const findings = result.findings || [];
    view.innerHTML = `
      <div class="audit-top">
        <section class="panel score-card">
          <div class="score-ring" style="--score:${score};--score-color:${color}">
            <div><b>${score}</b><small>из 100</small></div>
          </div>
          <div class="score-label">${score >= 80 ? 'Система защищена' : score >= 50 ? 'Есть замечания' : 'Требуется внимание'}</div>
        </section>
        <section class="panel audit-summary">
          <div class="eyebrow">Проверка системы</div>
          <h2>${score >= 80 ? 'Критичных проблем не найдено' : 'Найдены слабые места'}</h2>
          <p>Проверено ${checks.length} ${plural(checks.length, ['компонент', 'компонента', 'компонентов'])}. Замечаний: ${result.issues || 0}. Последняя проверка: ${esc(fmtDate(result.checked_at))}.</p>
          <div class="btn-row">
            <button class="btn btn-primary" id="runAuditBtn" type="button">${icon('refresh')} Проверить снова</button>
            <span class="badge plain">длительность: ${esc(fmtDuration(result.duration))}</span>
          </div>
        </section>
      </div>
      <div class="checks-grid">${checks.map((check) => `
        <section class="panel check-card">
          <div class="check-head">
            <div class="check-title"><span class="check-dot ${esc(check.status)}"></span>${esc(check.title)}</div>
            <span class="badge plain">${esc(CHECK_LABEL[check.status] || check.status)}</span>
          </div>
          <div class="check-value">${esc(check.value)}</div>
          ${(check.details || []).length ? `<details><summary>Подробнее (${check.details.length})</summary><ul class="check-details">${check.details.slice(0, 12).map((item) => `<li>${esc(item)}</li>`).join('')}</ul></details>` : ''}
          ${check.recommendation ? `<div class="check-reco">${esc(check.recommendation)}</div>` : ''}
        </section>`).join('')}</div>
      ${findings.length ? `<section class="panel findings">
        <div class="panel-head"><h3>${icon('alert')} Замечания</h3><span class="badge act-detected">${findings.length}</span></div>
        ${findings.map((finding) => `<div class="finding-row">${sevBadge(finding.severity)}<div><b>${esc(finding.title)}</b><p>${esc(finding.description)}</p></div></div>`).join('')}
      </section>` : ''}`;
    bindAuditActions(view);
  }

  function bindAuditActions(view) {
    view.onclick = async (event) => {
      const button = event.target.closest('#runAuditBtn');
      if (!button) return;
      button.disabled = true;
      try {
        const response = await api('/api/audit/run', { method: 'POST', body: {} });
        state.auditData = response;
        drawAudit(response);
        startAuditPolling();
        toast('Проверка системы запущена', 'Результаты появятся через несколько секунд.', 'success');
      } catch (error) {
        button.disabled = false;
        toast('Не удалось запустить проверку', error.message, 'error');
      }
    };
    view.onchange = null;
    view.onsubmit = null;
  }

  function startAuditPolling() {
    if (state.auditTimer) clearInterval(state.auditTimer);
    state.auditTimer = setInterval(async () => {
      if (state.page !== 'audit') {
        clearInterval(state.auditTimer);
        state.auditTimer = null;
        return;
      }
      try {
        const response = await api('/api/audit');
        state.auditData = response;
        drawAudit(response);
        if (!response.running) {
          clearInterval(state.auditTimer);
          state.auditTimer = null;
          refreshAll(false);
        }
      } catch (error) {
        console.warn('audit poll failed', error);
      }
    }, 1800);
  }

  // ---------------------------------------------------------------- signatures
  async function renderSignaturesPage() {
    const view = $('#view');
    view.innerHTML = loaderPanel('Загружается база сигнатур…');
    view.onclick = null;
    view.onchange = null;
    view.onsubmit = null;
    try {
      const response = await api('/api/signatures');
      if (state.page !== 'signatures') return;
      state.sigData = response;
      drawSignaturesPage();
    } catch (error) {
      view.innerHTML = `<div class="panel empty-state"><div class="empty-ico">${icon('alert')}</div><h3>Не удалось загрузить сигнатуры</h3><p>${esc(error.message)}</p></div>`;
    }
  }

  function sigTestResultHTML() {
    if (!state.sigTest) return '<div class="test-result">Результат проверки появится здесь.</div>';
    const hits = state.sigTest.hits || [];
    if (!hits.length) return '<div class="test-result clean">Совпадений не найдено — образец не детектируется.</div>';
    return `<div class="test-result hit">Найдено правил: ${hits.length}<ul>${hits.map((hit) => `<li>${esc(hit.name)} — ${esc(SEV_LABEL[hit.severity] || hit.severity)}</li>`).join('')}</ul></div>`;
  }

  function drawSignaturesPage() {
    const view = $('#view');
    const data = state.sigData || { info: {}, custom: [] };
    const info = data.info || {};
    const custom = data.custom || [];
    const categories = info.categories || {};
    const categoryPills = Object.entries(categories).map(([key, count]) => `<span class="cat-pill">${esc(CATEGORY_LABEL[key] || key)} <b>${fmtNum(count)}</b></span>`).join('');
    view.innerHTML = `
      <div class="sig-stats">
        <div class="panel stat-card"><div class="stat-top"><span class="stat-label">Всего правил</span><span class="stat-ico">${icon('database')}</span></div><div class="stat-value">${fmtNum(info.count || 0)}</div><div class="stat-sub">включая пользовательские</div></div>
        <div class="panel stat-card"><div class="stat-top"><span class="stat-label">Версия базы</span><span class="stat-ico cyan">${icon('refresh')}</span></div><div class="stat-value" style="font-size:18px">${esc(info.version || '—')}</div><div class="stat-sub">${esc(info.publisher || 'JDM Soft Labs')}</div></div>
        <div class="panel stat-card"><div class="stat-top"><span class="stat-label">Хэши файлов</span><span class="stat-ico violet">${icon('lock')}</span></div><div class="stat-value">${fmtNum(info.hashes || 0)}</div><div class="stat-sub">SHA-256</div></div>
        <div class="panel stat-card"><div class="stat-top"><span class="stat-label">Свои правила</span><span class="stat-ico danger">${icon('plus')}</span></div><div class="stat-value">${fmtNum(info.custom || 0)}</div><div class="stat-sub">добавлены вручную</div></div>
      </div>
      <div class="sig-grid">
        <section class="panel">
          <div class="panel-head"><h3>${icon('list')} Пользовательские правила</h3><a class="link" href="/api/signatures/export?token=${encodeURIComponent(token)}">Экспорт</a></div>
          <div class="panel-body">
            <div class="sig-list">${custom.length ? custom.map((sig) => `<div class="sig-item">
              <div class="cell"><b>${esc(sig.name)}</b><small>${esc(sig.kind)} • ${esc(sig.pattern)}</small></div>
              ${sevBadge(sig.severity)}
              <button class="mini-btn danger" data-remove-sig="${esc(sig.id)}" title="Удалить правило" type="button">${icon('trash')}</button>
            </div>`).join('') : '<div class="feed-empty">Пока нет своих правил. Добавьте сигнатуру справа — она сразу начнёт работать.</div>'}</div>
            <div class="import-row" style="margin-top:14px">
              <input type="file" id="sigImportFile" class="file-input" accept="application/json,.json">
              <button class="btn btn-sm" id="sigImportBtn" type="button">${icon('upload')} Импорт базы</button>
              <span class="cell-sub">JSON с массивом signatures</span>
            </div>
            <div class="test-zone" style="margin-top:20px">
              <div class="field-label">Проверка сигнатур на образце</div>
              <textarea class="input" id="sigTestInput" placeholder="Вставьте подозрительный текст или команду…" style="min-height:74px;font-family:var(--mono)"></textarea>
              <button class="btn btn-sm" id="sigTestBtn" type="button">${icon('search')} Проверить текст</button>
              <div id="sigTestResult">${sigTestResultHTML()}</div>
            </div>
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>${icon('plus')} Новое правило</h3><span class="badge plain">text / regex / hex</span></div>
          <div class="panel-body">
            <form id="sigForm" class="custom-sig-form">
              <div class="form-grid">
                <div class="field full"><label>Название</label><input name="name" type="text" placeholder="Trojan:Win32/MyRule" required maxlength="120"></div>
                <div class="field"><label>Тип шаблона</label><select name="kind"><option value="text">text — строка</option><option value="regex">regex — выражение</option><option value="hex">hex — байты</option></select></div>
                <div class="field"><label>Уровень</label><select name="severity"><option value="medium" selected>Средний</option><option value="high">Высокий</option><option value="critical">Критичный</option><option value="low">Низкий</option></select></div>
                <div class="field full"><label>Шаблон</label><textarea name="pattern" placeholder="powershell -enc или (?i)evil\\s+pattern" required></textarea></div>
                <div class="field full"><label>Расширения (через запятую, пусто = все)</label><input name="targets" type="text" placeholder="exe, dll, ps1"></div>
                <div class="field full"><label>Описание</label><input name="description" type="text" placeholder="Что означает это правило"></div>
              </div>
              <button class="btn btn-primary" type="submit">${icon('check')} Добавить правило</button>
            </form>
          </div>
        </section>
      </div>
      <section class="panel" style="margin-top:15px">
        <div class="panel-head"><h3>${icon('database')} Категории базы</h3><span class="badge plain">${fmtNum(info.count || 0)} правил</span></div>
        <div class="panel-body"><div class="cat-cloud">${categoryPills || '<span class="muted">Нет данных</span>'}</div>
        <div class="note-box info" style="margin-top:14px">${icon('info')}<div>${esc(info.notes || 'База сигнатур локальная. Пользовательские правила хранятся отдельно и не перезаписываются при обновлении.')}</div></div></div>
      </section>`;

    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.id === 'sigTestBtn') {
        const sample = ($('#sigTestInput') || {}).value || '';
        if (!sample.trim()) { toast('Введите текст', 'Образец для проверки не может быть пустым.', 'warn'); return; }
        button.disabled = true;
        try {
          const response = await api('/api/signatures/test', { method: 'POST', body: { sample } });
          state.sigTest = { hits: response.hits || [] };
          const result = $('#sigTestResult');
          if (result) result.innerHTML = sigTestResultHTML();
        } catch (error) { toast('Ошибка проверки', error.message, 'error'); }
        finally { button.disabled = false; }
        return;
      }
      if (button.id === 'sigImportBtn') {
        const input = $('#sigImportFile');
        if (input) input.click();
        return;
      }
      if (button.dataset.removeSig) {
        const ok = await confirmDialog({ title: 'Удалить правило?', text: 'Правило перестанет использоваться при проверках.', confirmText: 'Удалить', danger: true });
        if (!ok) return;
        try {
          const response = await api('/api/signatures/custom', { method: 'POST', body: { action: 'remove', id: button.dataset.removeSig } });
          state.sigData = response;
          drawSignaturesPage();
          toast('Правило удалено', '', 'success');
        } catch (error) { toast('Не удалось удалить', error.message, 'error'); }
      }
    };

    view.onchange = async (event) => {
      if (event.target.id === 'sigImportFile') {
        const file = event.target.files && event.target.files[0];
        if (!file) return;
        try {
          const text = await file.text();
          const payload = JSON.parse(text);
          const response = await api('/api/signatures/import', { method: 'POST', body: { payload } });
          state.sigData = response;
          drawSignaturesPage();
          toast('Импорт завершён', `Добавлено правил: ${response.added}.`, 'success');
        } catch (error) {
          toast('Импорт не выполнен', error.message || 'Проверьте формат JSON.', 'error');
        }
      }
    };

    view.onsubmit = async (event) => {
      if (event.target.id !== 'sigForm') return;
      event.preventDefault();
      const form = event.target;
      const formData = new FormData(form);
      const targets = String(formData.get('targets') || '').split(',').map((item) => item.trim()).filter(Boolean);
      try {
        const response = await api('/api/signatures/custom', {
          method: 'POST',
          body: {
            action: 'add',
            name: formData.get('name'),
            kind: formData.get('kind'),
            severity: formData.get('severity'),
            pattern: formData.get('pattern'),
            description: formData.get('description'),
            targets: targets.length ? targets : ['*']
          }
        });
        state.sigData = response;
        state.sigTest = null;
        drawSignaturesPage();
        toast('Правило добавлено', response.signature ? response.signature.name : '', 'success');
      } catch (error) {
        toast('Не удалось добавить правило', error.message, 'error');
      }
    };
  }

  // ---------------------------------------------------------------- logs
  async function renderLogsPage() {
    const view = $('#view');
    view.innerHTML = loaderPanel('Загружается журнал…');
    view.onclick = null;
    view.onchange = null;
    view.onsubmit = null;
    try {
      const response = await api('/api/logs');
      if (state.page !== 'logs') return;
      state.logsData = response;
      drawLogsPage();
    } catch (error) {
      view.innerHTML = `<div class="panel empty-state"><div class="empty-ico">${icon('alert')}</div><h3>Не удалось загрузить журнал</h3><p>${esc(error.message)}</p></div>`;
    }
  }

  function drawLogsPage() {
    const view = $('#view');
    const data = state.logsData || { items: [], history: [] };
    const events = data.items || [];
    const history = data.history || [];
    const isEvents = state.logTab === 'events';
    const levelLabel = { info: 'Инфо', success: 'Успех', warn: 'Вним.', threat: 'Угроза', error: 'Ошибка' };
    const rows = isEvents
      ? events.map((item) => `<tr>
          <td class="log-time">${esc(fmtDate(item.time))}</td>
          <td><span class="log-level ${esc(item.level)}">${esc(levelLabel[item.level] || item.level)}</span></td>
          <td>${esc(item.message)}</td>
        </tr>`).join('')
      : history.map((item) => `<tr>
          <td class="nowrap"><span class="cell-main">${esc(fmtDate(item.finished_at))}</span><div class="cell-sub">${esc(fmtDuration(item.duration))}</div></td>
          <td><span class="badge plain">${esc(KIND_LABEL[item.kind] || item.kind || '—')}</span><div class="cell-sub" style="max-width:260px">${esc(item.path || 'стандартные области')}</div></td>
          <td>${fmtNum(item.scanned || 0)}</td>
          <td>${(item.threats_total || 0) ? `<span class="badge sev-high">${fmtNum(item.threats_total)}</span>` : '<span class="muted">0</span>'}</td>
          <td>${item.cancelled ? '<span class="badge plain">Остановлена</span>' : '<span class="badge act-quarantined">Завершена</span>'}</td>
          <td><a class="btn btn-sm btn-ghost" href="${reportURL(item.id)}" target="_blank" rel="noopener">${icon('file')} Отчёт</a></td>
        </tr>`).join('');
    view.innerHTML = `
      <div class="section-head">
        <div class="tabs">
          <button class="tab ${isEvents ? 'active' : ''}" data-tab="events" type="button">События</button>
          <button class="tab ${!isEvents ? 'active' : ''}" data-tab="history" type="button">История проверок</button>
        </div>
        <a class="btn btn-sm btn-ghost" href="/api/logs/export?token=${encodeURIComponent(token)}">${icon('download')} Экспорт CSV</a>
      </div>
      <section class="panel">
        <div class="table-wrap"><table class="data-table">
          ${isEvents
            ? `<thead><tr><th style="width:150px">Время</th><th style="width:90px">Уровень</th><th>Событие</th></tr></thead><tbody>${rows || '<tr><td colspan="3" class="muted" style="padding:30px;text-align:center">Журнал пока пуст.</td></tr>'}</tbody>`
            : `<thead><tr><th>Дата</th><th>Тип</th><th>Файлов</th><th>Угроз</th><th>Статус</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="6" class="muted" style="padding:30px;text-align:center">Проверок ещё не было.</td></tr>'}</tbody>`}
        </table></div>
      </section>`;
    view.onclick = (event) => {
      const tab = event.target.closest('[data-tab]');
      if (!tab) return;
      state.logTab = tab.dataset.tab;
      drawLogsPage();
    };
    view.onchange = null;
    view.onsubmit = null;
  }

  // ---------------------------------------------------------------- settings
  function renderSettingsPage() {
    const view = $('#view');
    const data = state.data;
    const app = data.app || {};
    const settings = data.settings || {};
    const signatures = data.signatures || {};
    view.innerHTML = `
      <div class="settings-grid">
        <section class="panel">
          <div class="panel-head"><h3>${icon('search')} Параметры сканирования</h3></div>
          <div class="panel-body">
            <div class="form-grid">
              <div class="field"><label>Максимальный размер файла, МБ</label><input id="maxFileSize" type="number" min="1" max="512" value="${esc(settings.max_file_size_mb || 64)}"></div>
              <div class="field"><label>Архивы</label><label class="toggle-row" style="padding:6px 0;border:0">
                <b style="font-size:11px">Проверять содержимое ZIP/Office</b>
                <span class="switch small"><input type="checkbox" id="scanArchives" ${settings.scan_archives ? 'checked' : ''}><i></i></span>
              </label></div>
              <div class="field full"><label class="toggle-row" style="padding:8px 0;border:0">
                <div><b style="font-size:12px">Проверять цифровую подпись Windows</b><small class="field-help">Подписанные доверенным сертификатом файлы не получают эвристические предупреждения. Точные сигнатуры всё равно проверяются.</small></div>
                <span class="switch small"><input type="checkbox" id="verifySignatures" ${settings.verify_signatures !== false ? 'checked' : ''}><i></i></span>
              </label></div>
            </div>
            <div class="btn-row" style="margin-top:14px"><button class="btn btn-sm btn-primary" id="saveScanSettings" type="button">${icon('check')} Сохранить</button></div>
            <div class="note-box" style="margin-top:16px">${icon('info')}<div>Файлы больше указанного размера пропускаются. Архивы распаковываются только в память и не более 10 МБ на проверку.</div></div>
          </div>
        </section>
        <section class="panel">
          <div class="panel-head"><h3>${icon('cpu')} О приложении</h3></div>
          <div class="panel-body">
            <div class="info-list">
              <div class="info-row"><span>Версия</span><b>JDM Soft ${esc(app.version || '')}</b></div>
              <div class="info-row"><span>Движок</span><b>сигнатуры + эвристика</b></div>
              <div class="info-row"><span>База</span><b>${esc(signatures.version || '—')} · ${fmtNum(signatures.count || 0)} правил</b></div>
              <div class="info-row"><span>Порт</span><b>${esc(app.port || '')}</b></div>
              <div class="info-row"><span>Время работы</span><b>${esc(fmtDuration(app.uptime || 0))}</b></div>
              <div class="info-row"><span>Хост</span><b>${esc(app.hostname || '')} / ${esc(app.user || '')}</b></div>
              <div class="info-row"><span>Система</span><b>${esc(app.os || '')}</b></div>
            </div>
          </div>
        </section>
        <section class="panel wide">
          <div class="panel-head"><h3>${icon('folder')} Данные приложения</h3><button class="btn btn-sm btn-ghost" id="openDataBtn" type="button">${icon('external')} Открыть папку</button></div>
          <div class="panel-body">
            <div class="info-row" style="border:0;padding-top:0"><span>Каталог данных</span><b class="mono" style="font-size:10.5px">${esc(app.data_dir || '')}</b></div>
            <div class="note-box info" style="margin-top:10px">${icon('lock')}<div>Токен доступа к API генерируется заново при каждом запуске. Интерфейс слушает только 127.0.0.1 и недоступен из локальной сети.</div></div>
          </div>
        </section>
        <section class="panel wide">
          <div class="panel-head"><h3>${icon('info')} Важно понимать</h3></div>
          <div class="panel-body">
            <div class="note-box">${icon('alert')}<div>JDM Soft — пользовательский антивирус с открытой локальной базой сигнатур и эвристикой. Он эффективен против известных шаблонов, подозрительных скриптов и автозапуска, но не заменяет облачную аналитику и драйверную защиту коммерческих продуктов. Не отключайте Microsoft Defender: используйте JDM Soft как дополнительный слой контроля.</div></div>
            <div class="btn-row" style="margin-top:16px"><a class="btn btn-sm btn-ghost" href="#signatures">${icon('database')} Управление базой</a><a class="btn btn-sm btn-ghost" href="#logs">${icon('list')} Журнал</a></div>
          </div>
        </section>
        <section class="panel wide danger-zone">
          <div class="panel-head"><h3>${icon('stop')} Завершение работы</h3></div>
          <div class="panel-body">
            <div class="toggle-row" style="border:0;padding-top:0">
              <div><b>Остановить JDM Soft</b><small>Мониторинг и локальный сервер будут остановлены. База, карантин и настройки сохранятся.</small></div>
              <button class="btn btn-danger" id="shutdownBtn" type="button">${icon('stop')} Завершить</button>
            </div>
          </div>
        </section>
      </div>`;

    view.onclick = async (event) => {
      const button = event.target.closest('button');
      if (!button) return;
      if (button.id === 'saveScanSettings') {
        const size = Number(($('#maxFileSize') || {}).value || 64);
        const archives = !!($('#scanArchives') || {}).checked;
        const verifySignatures = !!($('#verifySignatures') || {}).checked;
        try {
          await saveSettings({ max_file_size_mb: size, scan_archives: archives, verify_signatures: verifySignatures }, 'Параметры сканирования сохранены.');
        } catch (error) { toast('Не удалось сохранить', error.message, 'error'); }
        return;
      }
      if (button.id === 'openDataBtn') {
        try { await api('/api/open-data', { method: 'POST', body: {} }); }
        catch (error) { toast('Не удалось открыть папку', error.message, 'error'); }
        return;
      }
      if (button.id === 'shutdownBtn') {
        const ok = await confirmDialog({
          title: 'Завершить JDM Soft?',
          text: 'Мониторинг и интерфейс будут остановлены. Чтобы вернуться, запустите JDM Soft снова.',
          confirmText: 'Завершить',
          danger: true
        });
        if (!ok) return;
        try {
          await api('/api/shutdown', { method: 'POST', body: {} });
          if (state.sse) state.sse.close();
          $('#view').innerHTML = `<div class="panel empty-state">
            <div class="empty-ico">${icon('check')}</div>
            <h3>JDM Soft завершил работу</h3>
            <p>Локальный сервер остановлен. Это окно можно закрыть, а приложение запустить снова через ярлык JDM Soft.</p>
          </div>`;
          $('#pageTitle').textContent = 'Работа завершена';
          $('#pageSubtitle').textContent = 'JDM Soft больше не запущен';
        } catch (error) {
          toast('Не удалось завершить', error.message, 'error');
        }
      }
    };
    view.onchange = null;
    view.onsubmit = null;
    view.oninput = null;
  }

  // ---------------------------------------------------------------- refresh / SSE / boot
  async function refreshAll(rerender = false) {
    if (!state.data) return;
    if (state.refreshing) { state.queuedRefresh = state.queuedRefresh || rerender; return; }
    state.refreshing = true;
    try {
      const data = await api('/api/bootstrap');
      state.data = data;
      state.scanRunning = !!(data.scan && data.scan.running);
      updateChrome();
      if (state.scanRunning) ensureScanPolling();
      if (rerender && ['dashboard', 'scan', 'quarantine', 'logs', 'settings', 'behaviour'].includes(state.page)) {
        renderPage();
      }
    } catch (error) {
      console.warn('bootstrap refresh failed', error);
    } finally {
      state.refreshing = false;
      if (state.queuedRefresh) {
        state.queuedRefresh = false;
        refreshAll(false);
      }
    }
  }

  function scheduleRefresh(rerender = false) {
    clearTimeout(state.refreshTimer);
    state.refreshTimer = setTimeout(() => refreshAll(rerender), 400);
  }

  function handleEvent(event) {
    if (!event || !event.type) return;
    if (event.type === 'scan_started') {
      state.scanRunning = true;
      ensureScanPolling();
      scheduleRefresh(state.page === 'scan' || state.page === 'dashboard');
      return;
    }
    if (event.type === 'scan_finished') {
      state.scanRunning = false;
      if (state.pollTimer) { clearInterval(state.pollTimer); state.pollTimer = null; }
      if (event.status === 'error') {
        toast('Проверка завершилась с ошибкой', event.error || '', 'error');
      } else if (event.status === 'cancelled') {
        toast('Проверка остановлена', `Проверено ${fmtNum(event.scanned || 0)} файлов.`, 'warn');
      } else if ((event.threats || 0) > 0) {
        toast('Проверка завершена', `Обнаружено угроз: ${fmtNum(event.threats)}. Откройте результаты.`, 'warn');
      } else {
        toast('Проверка завершена', `Проверено ${fmtNum(event.scanned || 0)} файлов, угроз не найдено.`, 'success');
      }
      refreshAll(false).then(() => {
        if (['scan', 'dashboard', 'quarantine', 'logs'].includes(state.page)) renderPage();
      });
      return;
    }
    if (event.type === 'threat') {
      const threat = event.threat || {};
      const action = threat.action === 'quarantined' ? 'помещён в карантин' : 'требует решения';
      toast('Обнаружена угроза', `${threat.name || 'Объект'}: ${threat.file_name || baseName(threat.path)} — ${action}.`, 'error');
      scheduleRefresh(state.page !== 'protection');
      return;
    }
    if (event.type === 'behaviour_alert') {
      const alert = event.alert || {};
      toast('Поведенческий сигнал', alert.description || 'Подозрительная активность процесса.', 'warn');
      scheduleRefresh(state.page === 'behaviour');
      return;
    }
    if (event.type === 'monitor_state') {
      scheduleRefresh(false);
      return;
    }
    if (event.type === 'audit_done') {
      refreshAll(false);
      if (state.page === 'audit') renderAuditPage();
      return;
    }
    if (event.type === 'quarantine_changed' || event.type === 'threats_updated') {
      scheduleRefresh(['dashboard', 'scan', 'quarantine'].includes(state.page));
    }
  }

  function connectSSE() {
    if (state.sse) {
      try { state.sse.close(); } catch (error) { /* ignore */ }
    }
    const source = new EventSource(`/api/events?token=${encodeURIComponent(token)}`);
    state.sse = source;
    source.onmessage = (event) => {
      try { handleEvent(JSON.parse(event.data)); }
      catch (error) { console.warn('bad event', error); }
    };
    source.onerror = () => {
      source.close();
      if (state.sseRetry) clearTimeout(state.sseRetry);
      state.sseRetry = setTimeout(connectSSE, 4000);
    };
  }

  function renderFatal(error) {
    $('#pageTitle').textContent = 'Нет связи с JDM Soft';
    $('#pageSubtitle').textContent = 'Локальный сервер не отвечает';
    $('#view').innerHTML = `<div class="panel empty-state">
      <div class="empty-ico">${icon('alert')}</div>
      <h3>Не удалось подключиться к движку</h3>
      <p>${esc(error && error.message ? error.message : 'Неизвестная ошибка')}</p>
      <button class="btn btn-primary" id="retryBoot" type="button">${icon('refresh')} Повторить</button>
    </div>`;
    const retry = $('#retryBoot');
    if (retry) retry.onclick = () => location.reload();
    $('#chipMonitor').className = 'chip off';
    $('#chipMonitor').innerHTML = '<span class="status-dot"></span> Мониторинг: н/д';
    $('#chipDefender').className = 'chip off';
    $('#chipDefender').innerHTML = '<span class="status-dot"></span> Defender: н/д';
  }

  function bindGlobal() {
    $('#refreshBtn').addEventListener('click', async (event) => {
      const button = event.currentTarget;
      button.classList.add('spin');
      try {
        await refreshAll(true);
        if (['audit', 'signatures', 'logs'].includes(state.page)) renderPage();
      } finally {
        setTimeout(() => button.classList.remove('spin'), 500);
      }
    });
    window.addEventListener('hashchange', route);
    window.addEventListener('beforeunload', () => {
      if (state.sse) state.sse.close();
    });
  }

  async function boot() {
    bindGlobal();
    const raw = (location.hash || '#dashboard').replace(/^#/, '');
    state.page = PAGE_META[raw] ? raw : 'dashboard';
    if (!location.hash) history.replaceState(null, '', '#dashboard');
    try {
      const data = await api('/api/bootstrap');
      state.data = data;
      state.scanRunning = !!(data.scan && data.scan.running);
      renderPage();
      if (!NO_SSE) connectSSE();
      if (state.scanRunning) ensureScanPolling();
    } catch (error) {
      renderFatal(error);
    }
  }

  boot();
})();
