  /* Topbar search */
test('UT-01', () => {
    document.body.innerHTML = `
        <form>
            <input id="global-search" type="search">
        </form>
    `;

    window.matchMedia = () => ({ matches: false });

    require('../app/static/js/app.js');

    const event = new KeyboardEvent('keydown', {
        key: '/',
        bubbles: true,
        cancelable: true
    });

    document.dispatchEvent(event);

    expect(document.activeElement.id).toBe('global-search');
});
/* Navigation drawer */
test('UT-02', () => {
    document.body.innerHTML = `
        <button class="nav-toggle" aria-expanded="false"></button>
        <aside id="sidebar">
            <a class="nav-link" href="#">Overview</a>
        </aside>
        <div data-nav-scrim hidden></div>
        <main id="main"></main>
    `;

    window.matchMedia = () => ({
        matches: false,
        addEventListener: () => {}
    });

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const toggle = document.querySelector('.nav-toggle');

    toggle.click();

    expect(document.body.classList.contains('nav-open')).toBe(true);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(document.querySelector('[data-nav-scrim]').hidden).toBe(false);
});

/* Alerts table*/
test('UT-03', () => {
    
document.body.innerHTML = `
    <table id="alert-table">
        <tbody class="alert" data-severity="critical" data-search="alert 1"></tbody>
        <tbody class="alert" data-severity="high" data-search="alert 2"></tbody>
        <tbody class="alert" data-severity="low" data-search="alert 3"></tbody>
    </table>

    <button data-severity-filter="all" aria-pressed="true"></button>
    <button data-severity-filter="critical" aria-pressed="false"></button>
    <div id="alert-empty" hidden></div>
    <span id="alert-count"></span>
`;


    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const criticalButton = document.querySelector(
        '[data-severity-filter="critical"]'
    );

    criticalButton.click();

    const alerts = document.querySelectorAll('tbody.alert');

    expect(alerts[0].hidden).toBe(false);
    expect(alerts[1].hidden).toBe(true);
    expect(alerts[2].hidden).toBe(true);

    expect(criticalButton.getAttribute('aria-pressed')).toBe('true');
});

test('UT-04', () => {
    document.body.innerHTML = `
        <input id="alert-search">

        <table id="alert-table">
            <tbody class="alert" data-severity="high" data-search="failed login user1"></tbody>
            <tbody class="alert" data-severity="critical" data-search="port scan server1"></tbody>
            <tbody class="alert" data-severity="low" data-search="normal traffic user2"></tbody>
        </table>
    `;

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const search = document.querySelector('#alert-search');
    const alerts = document.querySelectorAll('tbody.alert');

    search.value = 'port scan';
    search.dispatchEvent(new Event('input', { bubbles: true }));

    expect(alerts[0].hidden).toBe(true);
    expect(alerts[1].hidden).toBe(false);
    expect(alerts[2].hidden).toBe(true);
});

/*function applySort */

/* Alert table - Sort by risk */
test('UT-05', () => {
    document.body.innerHTML = `
        <table id="alert-table">
            <thead>
                <tr>
                    <th aria-sort="none">
                        <button class="sort-btn" data-sort="risk">
                            Risk
                        </button>
                    </th>
                </tr>
            </thead>

            <tbody class="alert" data-risk="30" data-time="2026-12-01">
                <tr class="alert-row"><td>Alert 1</td></tr>
            </tbody>

            <tbody class="alert" data-risk="90" data-time="2026-12-03">
                <tr class="alert-row"><td>Alert 2</td></tr>
            </tbody>

            <tbody class="alert" data-risk="60" data-time="2026-12-02">
                <tr class="alert-row"><td>Alert 3</td></tr>
            </tbody>
        </table>
    `;

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const riskButton = document.querySelector(
        '[data-sort="risk"]'
    );

    const table = document.querySelector('#alert-table');

    // First click: Descending
    riskButton.click();

    let alerts = [...table.querySelectorAll('tbody.alert')];

    expect(alerts.map(alert => alert.dataset.risk))
        .toEqual(['90', '60', '30']);

    expect(riskButton.closest('th').getAttribute('aria-sort'))
        .toBe('descending');

    // Second click: Ascending
    riskButton.click();

    alerts = [...table.querySelectorAll('tbody.alert')];

    expect(alerts.map(alert => alert.dataset.risk))
        .toEqual(['30', '60', '90']);

    expect(riskButton.closest('th').getAttribute('aria-sort'))
        .toBe('ascending');
});
/*function initPrintButtons()*/
/* Report - Print button */
test('UT-06', () => {
    document.body.innerHTML = `
        <button type="button" data-print>
            Print / Save as PDF
        </button>
    `;

    window.print = jest.fn();

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const printButton = document.querySelector('[data-print]');

    printButton.click();

    expect(window.print).toHaveBeenCalledTimes(1);
});
/*initVolumeChart*/

/* Dashboard - Volume chart tooltip */
test('UT-07', () => {
    document.body.innerHTML = `
        <div id="volume-figure">
            <div id="volume-chart"></div>
            <div id="volume-tooltip" hidden></div>
        </div>

        <script id="volume-data" type="application/json">
            {
                "as_of": "2026-12-14T12:30:00Z",
                "rows": [
                    {
                        "start": "2026-12-14T11:00:00Z",
                        "events": 100,
                        "critical": 2,
                        "high": 3,
                        "medium": 4,
                        "low": 1
                    }
                ],
                "annotations": []
            }
        </script>
    `;

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const svg = document.querySelector('#volume-chart svg');
    const tooltip = document.querySelector('#volume-tooltip');

    expect(svg).not.toBeNull();

    svg.getBoundingClientRect = () => ({
        left: 0,
        top: 0,
        width: 300,
        height: 252
    });

    const event = new MouseEvent('pointermove', {
    clientX: 166,
    clientY: 100,
    bubbles: true
    });
    svg.dispatchEvent(event);

    expect(tooltip.hidden).toBe(false);
    expect(tooltip.textContent).toContain('Events');
    expect(tooltip.textContent).toContain('100');
    expect(tooltip.textContent).toContain('Alerts');
    expect(tooltip.textContent).toContain('10');
    expect(tooltip.textContent).toContain('Critical');
    expect(tooltip.textContent).toContain('2');
});
