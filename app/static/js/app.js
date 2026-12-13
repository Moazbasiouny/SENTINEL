
/* SENTINEL · app.js
   Vanilla JS, no dependencies. Each feature is an init function that exits
   early if its markup isn't on the page, so this file is safe on every template. */

(() => {
  'use strict';

  const $ = (selector, scope = document) => scope.querySelector(selector);
  const $$ = (selector, scope = document) => Array.from(scope.querySelectorAll(selector));

  const prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const isTypingTarget = (node) => node instanceof Element && node.matches('input, textarea, select, [contenteditable]');

  /* Navigation drawer */
  function initNavigation() {
    const toggle = $('.nav-toggle');
    const sidebar = $('#sidebar');
    const scrim = $('[data-nav-scrim]');
    const main = $('#main');
    if (!toggle || !sidebar || !scrim) return;

    const isOpen = () => document.body.classList.contains('nav-open');

    const setOpen = (open, { restoreFocus = false } = {}) => {
      document.body.classList.toggle('nav-open', open);
      toggle.setAttribute('aria-expanded', String(open));
      scrim.hidden = !open;
      if (main) main.toggleAttribute('inert', open);

      if (open) {
        const first = $('.nav-link', sidebar);
        if (first) first.focus();
      } else if (restoreFocus) {
        toggle.focus();
      }
    };

    toggle.addEventListener('click', () => setOpen(!isOpen()));
    scrim.addEventListener('click', () => setOpen(false));

    document.addEventListener('keydown', (event) => {
      if (event.key === 'Escape' && isOpen()) setOpen(false, { restoreFocus: true });
    });

    $$('.nav-link', sidebar).forEach((link) => {
      link.addEventListener('click', () => {
        if (link.getAttribute('aria-disabled') !== 'true') setOpen(false);
      });
    });

    window.matchMedia('(min-width: 1024px)').addEventListener('change', (event) => {
      if (event.matches) setOpen(false);
    });
  }

  /* Prevent links to unfinished modules from jumping to the top. */
  function initPlannedLinks() {
    $$('[data-planned]').forEach((link) => {
      link.addEventListener('click', (event) => event.preventDefault());
    });
  }

  /* Print / Save as PDF buttons on report pages (the browser does the printing). */
  function initPrintButtons() {
    $$('[data-print]').forEach((button) => {
      button.addEventListener('click', () => window.print());
    });
  }

  /* Topbar search */
  function initGlobalSearch() {
    const input = $('#global-search');
    if (!input) return;

    document.addEventListener('keydown', (event) => {
      if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey) return;
      if (isTypingTarget(event.target)) return;

      event.preventDefault();
      input.focus();
      input.select();
    });

    const form = input.closest('form');
    // Server-side search (Events, Incidents, Rules, Threat intel) is a normal GET form.
    if (form && form.dataset.searchMode === 'local') {
      form.addEventListener('submit', (event) => {
        event.preventDefault();
        const target = $('#alerts');
        if (target) {
          target.scrollIntoView({
            behavior: prefersReducedMotion ? 'auto' : 'smooth',
            block: 'start'
          });
        }
      });
    }
  }

  /* Alerts table: filter, search, sort, expand */
  function initAlertTable() {
    const table = $('#alert-table');
    if (!table) return;

    const bodies = $$('tbody.alert', table);
    const emptyState = $('#alert-empty', table);
    const filterButtons = $$('[data-severity-filter]');
    const statusButtons = $$('[data-status-filter]');   // only on the Alerts page
    const searchInputs = [$('#alert-search'), $('#global-search')].filter(Boolean);
    const counter = $('#alert-count');

    const state = {
      severity: 'all',
      status: 'all',
      query: '',
      sortKey: 'time',
      sortDir: 'desc'
    };

    const haystack = new Map(
      bodies.map((body) => [
        body,
        (body.dataset.search || '').toLowerCase()
      ])
    );

    function applyFilters() {
      const query = state.query.trim().toLowerCase();
      let visible = 0;

      bodies.forEach((body) => {
        const matchesSeverity =
          state.severity === 'all' ||
          body.dataset.severity === state.severity;

        const matchesStatus =
          state.status === 'all' ||
          body.dataset.status === state.status;

        const matchesQuery =
          !query || haystack.get(body).includes(query);

        const show = matchesSeverity && matchesStatus && matchesQuery;
        body.hidden = !show;

        if (show) visible += 1;
      });

      if (emptyState) emptyState.hidden = visible !== 0;

      if (counter) {
        counter.textContent =
          `Showing ${visible} of ${bodies.length} loaded alerts`;
      }
    }

    function applySort() {
      const direction = state.sortDir === 'asc' ? 1 : -1;

      // Numeric sort keys and the data attribute holding each one.
      // Anything else (time) sorts on the ISO timestamp text.
      const numeric = { risk: 'risk', events: 'events', severity: 'sevRank' };

      const value = (body) =>
        state.sortKey in numeric
          ? Number(body.dataset[numeric[state.sortKey]])
          : body.dataset.time;

      const sorted = [...bodies].sort((a, b) => {
        const left = value(a);
        const right = value(b);

        if (left < right) return -direction;
        if (left > right) return direction;

        return b.dataset.time.localeCompare(a.dataset.time);
      });

      sorted.forEach((body) => table.append(body));

      $$('th[aria-sort]', table).forEach((th) => {
        const button = $('.sort-btn', th);
        const key = button ? button.dataset.sort : null;

        th.setAttribute(
          'aria-sort',
          key === state.sortKey
            ? (state.sortDir === 'asc' ? 'ascending' : 'descending')
            : 'none'
        );
      });
    }

    function toggleRow(row) {
      const body = row.closest('tbody');
      const detail = $('.alert-detail', body);
      const button = $('.row-toggle', row);

      const open = detail.hidden;
      detail.hidden = !open;
      body.classList.toggle('is-open', open);
      button.setAttribute('aria-expanded', String(open));
    }

    filterButtons.forEach((button) => {
      button.addEventListener('click', () => {
        state.severity = button.dataset.severityFilter;

        filterButtons.forEach((other) => {
          other.setAttribute('aria-pressed', String(other === button));
        });

        applyFilters();
      });
    });

    statusButtons.forEach((button) => {
      button.addEventListener('click', () => {
        state.status = button.dataset.statusFilter;

        statusButtons.forEach((other) => {
          other.setAttribute('aria-pressed', String(other === button));
        });

        applyFilters();
      });
    });

    searchInputs.forEach((input) => {
      input.addEventListener('input', () => {
        state.query = input.value;

        searchInputs.forEach((other) => {
          if (other !== input) other.value = input.value;
        });

        applyFilters();
      });
    });

    $$('.sort-btn', table).forEach((button) => {
      button.addEventListener('click', () => {
        const key = button.dataset.sort;

        if (state.sortKey === key) {
          state.sortDir = state.sortDir === 'desc' ? 'asc' : 'desc';
        } else {
          state.sortKey = key;
          state.sortDir = 'desc';
        }

        applySort();
      });
    });

    table.addEventListener('click', (event) => {
      const row = event.target.closest('tr.alert-row');
      if (!row) return;

      const selection = window.getSelection
        ? window.getSelection().toString()
        : '';

      if (selection && !event.target.closest('.row-toggle')) return;

      toggleRow(row);
    });
  }

  /* Event volume + alert chart */
  function initVolumeChart() {
    const canvas = $('#volume-chart');
    const dataNode = $('#volume-data');
    const tooltip = $('#volume-tooltip');
    const figure = $('#volume-figure');

    if (!canvas || !dataNode || !tooltip || !figure) return;

    let payload;

    try {
      payload = JSON.parse(dataNode.textContent);
    } catch {
      return;
    }

    if (!payload || !Array.isArray(payload.rows) || payload.rows.length === 0) {
      return;
    }

    const SEVERITIES = ['critical', 'high', 'medium', 'low'];
    const HOUR_MS = 3600000;
    const SVG_NS = 'http://www.w3.org/2000/svg';

    const number = new Intl.NumberFormat('en-US');
    const compact = new Intl.NumberFormat('en-US', {
      notation: 'compact',
      maximumFractionDigits: 1
    });

    const dayFormat = new Intl.DateTimeFormat('en-GB', {
      day: 'numeric',
      month: 'short',
      timeZone: 'UTC'
    });

    const capitalise = (text) =>
      text.charAt(0).toUpperCase() + text.slice(1);

    const asOf = typeof payload.as_of === 'string' ? payload.as_of : '';
    const asOfMs = Date.parse(asOf);
    const asOfLabel = asOf.slice(11, 16);

    const rows = payload.rows.map((row) => {
      const startMs = Date.parse(row.start);
      const hour = Number(row.start.slice(11, 13));
      const partial =
        Number.isFinite(asOfMs) && startMs + HOUR_MS > asOfMs;

      return {
        ...row,
        hour,
        label: row.start.slice(11, 16),
        day: dayFormat.format(new Date(startMs)),
        end: partial
          ? asOfLabel
          : `${String((hour + 1) % 24).padStart(2, '0')}:00`,
        partial,
        alerts: row.critical + row.high + row.medium + row.low
      };
    });

    const notes = (payload.annotations || [])
      .map((note) => ({
        ...note,
        index: rows.findIndex((row) => row.start === note.start)
      }))
      .filter((note) => note.index >= 0);

    const noteByIndex = new Map(
      notes.map((note) => [note.index, note])
    );

    const svgEl = (name, attrs = {}, text) => {
      const node = document.createElementNS(SVG_NS, name);

      Object.entries(attrs).forEach(([key, value]) => {
        node.setAttribute(key, value);
      });

      if (text !== undefined) node.textContent = text;
      return node;
    };

    const htmlEl = (tag, className, text) => {
      const node = document.createElement(tag);

      if (className) node.className = className;
      if (text !== undefined) node.textContent = text;

      return node;
    };

    function describeChart() {
      const peak = (key) =>
        rows.reduce(
          (best, row) => row[key] > best[key] ? row : best,
          rows[0]
        );

      const peakAlerts = peak('alerts');
      const peakEvents = peak('events');
      const first = rows[0];

      const parts = [
        `Hourly event volume and alert counts from ${first.day} ${first.label} to ${asOfLabel} UTC.`,
        `Alerts peak at ${peakAlerts.label} UTC with ${peakAlerts.alerts}.`,
        `Event volume peaks at ${peakEvents.label} UTC with ${number.format(peakEvents.events)}.`
      ];

      notes.forEach((note) => {
        parts.push(
          `${note.id}, ${note.text}, at ${rows[note.index].label} UTC.`
        );
      });

      canvas.setAttribute('aria-label', parts.join(' '));

      const table = htmlEl('table');
      table.append(
        htmlEl('caption', '', 'Hourly events and alerts by severity (UTC)')
      );

      const head = htmlEl('tr');

      ['Hour (UTC)', 'Events', 'Critical', 'High', 'Medium', 'Low']
        .forEach((title) => {
          const th = htmlEl('th', '', title);
          th.scope = 'col';
          head.append(th);
        });

      const thead = htmlEl('thead');
      thead.append(head);
      table.append(thead);

      const body = htmlEl('tbody');

      rows.forEach((row) => {
        const tr = htmlEl('tr');

        const th = htmlEl(
          'th',
          '',
          `${row.day} ${row.label}${row.partial ? ` (partial, to ${row.end})` : ''}`
        );

        th.scope = 'row';

        tr.append(
          th,
          ...[row.events, row.critical, row.high, row.medium, row.low]
            .map((value) => htmlEl('td', '', String(value)))
        );

        body.append(tr);
      });

      table.append(body);

      const wrapper = htmlEl('div', 'visually-hidden');
      wrapper.append(table);
      figure.append(wrapper);
    }

    let guide = null;

    const hideTooltip = () => {
      if (guide) guide.setAttribute('hidden', '');
      tooltip.hidden = true;
    };

    // Top of the events axis: a round number just above the data, so the line
    // uses the plot height at any volume. The middle tick (max / 2) stays a whole
    // number: even values up to 20, then 12, 15, 20, 30, 40, 50, 60, 80 or 100 tenths
    // of a power of ten.
    function niceMax(peak) {
      const padded = peak * 1.15;

      if (padded <= 20) {
        return Math.max(4, 2 * Math.ceil(padded / 2));
      }

      const tenth = Math.pow(10, Math.floor(Math.log10(padded)) - 1);
      const step = [10, 12, 15, 20, 30, 40, 50, 60, 80, 100].find(
        (multiple) => multiple * tenth >= padded
      );

      return step * tenth;
    }

    function draw() {
      const width = Math.max(canvas.clientWidth, 300);
      const height = 252;

      const margin = { left: 42, right: 10 };
      const eventsPlot = { top: 20, height: 86 };
      const alertsPlot = { top: 138, height: 80 };
      const bottom = alertsPlot.top + alertsPlot.height;

      const count = rows.length;
      const innerWidth = width - margin.left - margin.right;
      const band = innerWidth / count;

      const xCenter = (index) =>
        margin.left + band * (index + 0.5);

      const eventsMax = niceMax(Math.max(...rows.map((r) => r.events)));

      const alertsMax =
        Math.ceil((Math.max(...rows.map((r) => r.alerts)) + 1) / 5) * 5;

      const eventsY = (value) =>
        eventsPlot.top + eventsPlot.height -
        (value / eventsMax) * eventsPlot.height;

      const svg = svgEl('svg', {
        viewBox: `0 0 ${width} ${height}`,
        width: '100%',
        height,
        focusable: 'false'
      });

      svg.append(
        svgEl(
          'text',
          {
            class: 'chart-title',
            x: margin.left,
            y: eventsPlot.top - 7
          },
          'EVENTS INGESTED PER HOUR'
        )
      );

      svg.append(
        svgEl(
          'text',
          {
            class: 'chart-title',
            x: margin.left,
            y: alertsPlot.top - 7
          },
          'ALERTS PER HOUR, BY SEVERITY'
        )
      );

      const drawGrid = (plot, max, format) => {
        [0, max / 2, max].forEach((tick) => {
          const y =
            plot.top + plot.height - (tick / max) * plot.height;

          svg.append(
            svgEl('line', {
              class: tick === 0 ? 'chart-base' : 'chart-grid',
              x1: margin.left,
              x2: width - margin.right,
              y1: y,
              y2: y
            })
          );

          svg.append(
            svgEl(
              'text',
              {
                class: 'chart-axis',
                x: margin.left - 8,
                y,
                dy: '0.32em',
                'text-anchor': 'end'
              },
              format(tick)
            )
          );
        });
      };

      drawGrid(eventsPlot, eventsMax, (v) =>
        v === 0 ? '0' : compact.format(v)
      );

      drawGrid(alertsPlot, alertsMax, (v) => String(v));

      notes.forEach((note) => {
        svg.append(
          svgEl('line', {
            class: 'chart-marker',
            x1: xCenter(note.index),
            x2: xCenter(note.index),
            y1: eventsPlot.top,
            y2: bottom
          })
        );
      });

      const points = rows.map((r, i) => [
        xCenter(i),
        eventsY(r.events)
      ]);

      const pathOf = (list) =>
        list.map(([x, y], i) =>
          `${i === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`
        ).join(' ');

      const baseY = eventsPlot.top + eventsPlot.height;

      svg.append(
        svgEl(
          'path',
          {
            class: 'chart-area',
            d: `${pathOf(points)} L${points[count - 1][0].toFixed(1)},${baseY} L${points[0][0].toFixed(1)},${baseY} Z`
          }
        )
      );

      if (rows[count - 1].partial && count > 1) {
        svg.append(
          svgEl('path', {
            class: 'chart-line',
            d: pathOf(points.slice(0, -1))
          })
        );

        svg.append(
          svgEl('path', {
            class: 'chart-line chart-line--partial',
            d: pathOf(points.slice(-2))
          })
        );
      } else {
        svg.append(
          svgEl('path', {
            class: 'chart-line',
            d: pathOf(points)
          })
        );
      }

      const barWidth = Math.max(2, band * 0.66);

      rows.forEach((row, i) => {
        let y = bottom;

        SEVERITIES.forEach((severity) => {
          const value = row[severity];
          if (!value) return;

          const barHeight = (value / alertsMax) * alertsPlot.height;
          y -= barHeight;

          svg.append(
            svgEl('rect', {
              class: `chart-bar is-${severity}`,
              x: (xCenter(i) - barWidth / 2).toFixed(1),
              y: y.toFixed(1),
              width: barWidth.toFixed(1),
              height: barHeight.toFixed(1)
            })
          );
        });
      });

      const step = width < 520 ? 6 : 3;

      rows.forEach((row, i) => {
        if (row.hour % step !== 0) return;

        svg.append(
          svgEl(
            'text',
            {
              class: 'chart-axis',
              x: xCenter(i),
              y: height - 20,
              'text-anchor': 'middle'
            },
            row.label
          )
        );

        if (row.hour === 0) {
          svg.append(
            svgEl(
              'text',
              {
                class: 'chart-axis',
                x: xCenter(i),
                y: height - 6,
                'text-anchor': 'middle'
              },
              row.day
            )
          );
        }
      });

      const occupied = [];

      notes.forEach((note) => {
        const x = xCenter(note.index);
        const textWidth = note.id.length * 7;
        const flip = x + 6 + textWidth > width - margin.right;

        const x0 = flip ? x - 6 - textWidth : x + 6;
        const x1 = x0 + textWidth;

        if (occupied.some(([a, b]) => x0 < b + 8 && x1 > a - 8)) {
          return;
        }

        occupied.push([x0, x1]);

        svg.append(
          svgEl(
            'text',
            {
              class: 'chart-note',
              x: flip ? x - 6 : x + 6,
              y: eventsPlot.top + 9,
              'text-anchor': flip ? 'end' : 'start'
            },
            note.id
          )
        );
      });

      guide = svgEl('line', {
        class: 'chart-guide',
        y1: eventsPlot.top,
        y2: bottom,
        hidden: ''
      });

      svg.append(guide);

      const showTooltip = (event) => {
        const box = svg.getBoundingClientRect();
        if (!box.width) return;

        const scale = box.width / width;
        const x = (event.clientX - box.left) / scale;
        const index = Math.floor((x - margin.left) / band);

        if (index < 0 || index >= count) {
          hideTooltip();
          return;
        }

        const row = rows[index];
        const cx = xCenter(index);

        guide.setAttribute('x1', cx);
        guide.setAttribute('x2', cx);
        guide.removeAttribute('hidden');

        const line = (label, value, severity) => {
          const item = htmlEl(
            'div',
            severity ? `tt-row is-sev is-${severity}` : 'tt-row'
          );

          item.append(
            htmlEl('span', '', label),
            htmlEl('b', '', value)
          );

          return item;
        };

        const title =
          `${row.day}, ${row.label}–${row.end} UTC${row.partial ? ' (partial hour)' : ''}`;

        const children = [
          htmlEl('div', 'tt-title', title),
          line('Events', number.format(row.events)),
          line('Alerts', String(row.alerts)),
          ...SEVERITIES
            .filter((s) => row[s] > 0)
            .map((s) => line(capitalise(s), String(row[s]), s))
        ];

        const note = noteByIndex.get(index);

        if (note) {
          const noteBox = htmlEl('div', 'tt-note');

          noteBox.append(
            htmlEl('span', 'mono', note.id),
            document.createTextNode(note.text)
          );

          children.push(noteBox);
        }

        tooltip.replaceChildren(...children);
        tooltip.hidden = false;

        const cxPx = cx * scale;
        const flip = cxPx > box.width * 0.55;

        const left = canvas.offsetLeft + cxPx +
          (flip ? -tooltip.offsetWidth - 12 : 12);

        tooltip.style.left = `${Math.max(0, left)}px`;
        tooltip.style.top = `${canvas.offsetTop + eventsPlot.top}px`;
      };

      svg.addEventListener('pointermove', showTooltip);
      svg.addEventListener('pointerdown', showTooltip);

      svg.addEventListener('pointerleave', (event) => {
        if (event.pointerType !== 'touch') hideTooltip();
      });

      canvas.replaceChildren(svg);
    }

    describeChart();
    draw();

    document.addEventListener('pointerdown', (event) => {
      if (!canvas.contains(event.target)) hideTooltip();
    });

    if ('ResizeObserver' in window) {
      let lastWidth = canvas.clientWidth;
      let frame = 0;

      new ResizeObserver(() => {
        if (canvas.clientWidth === lastWidth) return;

        lastWidth = canvas.clientWidth;
        cancelAnimationFrame(frame);
        frame = requestAnimationFrame(draw);
      }).observe(canvas);
    } else {
      window.addEventListener('resize', draw);
    }
  }

  initNavigation();
  initPlannedLinks();
  initPrintButtons();
  initGlobalSearch();
  initAlertTable();
  initVolumeChart();
})();
