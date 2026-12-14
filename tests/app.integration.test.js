
/* IT-JS-01: Global Search and Severity Filter Integration */

test('IT_JS_01', () => {

    document.body.innerHTML = `
        <input id="global-search">
        <input id="alert-search">

        <table id="alert-table">
            <tbody class="alert"
                data-severity="high"
                data-search="failed login user1">
            </tbody>

            <tbody class="alert"
                data-severity="critical"
                data-search="failed login admin">
            </tbody>

            <tbody class="alert"
                data-severity="low"
                data-search="normal traffic user2">
            </tbody>
        </table>

        <button data-severity-filter="all"
            aria-pressed="true"></button>

        <button data-severity-filter="critical"
            aria-pressed="false"></button>

        <div id="alert-empty" hidden></div>
        <span id="alert-count"></span>
    `;

    window.matchMedia = () => ({
        matches: false,
        addEventListener: () => {}
    });

    jest.isolateModules(() => {
        require('../app/static/js/app.js');
    });

    const globalSearch = document.querySelector('#global-search');
    const alertSearch = document.querySelector('#alert-search');

    const alerts = document.querySelectorAll('tbody.alert');

    // Step 1: Perform global search
    globalSearch.value = 'failed login';

    globalSearch.dispatchEvent(
        new Event('input', { bubbles: true })
    );

    // Verify search synchronization
    expect(alertSearch.value).toBe('failed login');

    // Verify search results
    expect(alerts[0].hidden).toBe(false);
    expect(alerts[1].hidden).toBe(false);
    expect(alerts[2].hidden).toBe(true);

    // Step 2: Apply Critical severity filter
    document.querySelector(
        '[data-severity-filter="critical"]'
    ).click();

    // Verify combined search and severity filtering
    expect(alerts[0].hidden).toBe(true);
    expect(alerts[1].hidden).toBe(false);
    expect(alerts[2].hidden).toBe(true);

    expect(
        document.querySelector(
            '[data-severity-filter="critical"]'
        ).getAttribute('aria-pressed')
    ).toBe('true');

    expect(
        document.querySelector('#alert-count').textContent
    ).toBe('Showing 1 of 3 loaded alerts');
});

/* IT-JS-02: Navigation Drawer Integration */

test('IT_JS_02', () => {

    document.body.innerHTML = `
        <button class="nav-toggle" aria-expanded="false">
            Menu
        </button>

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
    const sidebar = document.querySelector('#sidebar');
    const scrim = document.querySelector('[data-nav-scrim]');

    // Step 1: Open navigation drawer
    toggle.click();

    expect(document.body.classList.contains('nav-open')).toBe(true);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(scrim.hidden).toBe(false);

    // Step 2: Close navigation drawer using Escape
    document.dispatchEvent(
        new KeyboardEvent('keydown', {
            key: 'Escape',
            bubbles: true
        })
    );

    expect(document.body.classList.contains('nav-open')).toBe(false);
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(scrim.hidden).toBe(true);
});
