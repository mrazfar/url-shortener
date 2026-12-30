(function () {
  // custom-path field toggle
  var radios = document.querySelectorAll('input[name="mode"]');
  var field = document.getElementById('slug-field');
  if (field && radios.length) {
    var slug = field.querySelector('input');
    var sync = function () {
      var custom = document.querySelector('input[name="mode"]:checked').value === 'custom';
      field.hidden = !custom;
      slug.required = custom;
      if (!custom) slug.value = '';
    };
    radios.forEach(function (r) { r.addEventListener('change', sync); });
    sync();
  }
  // domain dropdown updates the "host/" prefix of the custom path
  var sel = document.getElementById('domain-select');
  var host = document.getElementById('prefix-host');
  if (sel && host) {
    var upd = function () { host.textContent = sel.options[sel.selectedIndex].dataset.host + '/'; };
    sel.addEventListener('change', upd);
    upd();
  }
  // copy buttons
  document.querySelectorAll('.copy').forEach(function (b) {
    b.addEventListener('click', function () {
      navigator.clipboard.writeText(b.dataset.url).then(function () {
        var t = b.textContent; b.textContent = 'Copied';
        setTimeout(function () { b.textContent = t; }, 1200);
      });
    });
  });
  // confirm dialogs
  document.querySelectorAll('form[data-confirm]').forEach(function (f) {
    f.addEventListener('submit', function (e) {
      if (!window.confirm(f.dataset.confirm)) e.preventDefault();
    });
  });
  // user menu
  var toggle = document.getElementById('user-toggle');
  var menu = document.getElementById('user-menu');
  if (toggle && menu) {
    var setOpen = function (open) {
      menu.hidden = !open;
      toggle.setAttribute('aria-expanded', String(open));
    };
    toggle.addEventListener('click', function () { setOpen(menu.hidden); });
    document.addEventListener('click', function (e) {
      if (!e.target.closest('.usermenu')) setOpen(false);
    });
    document.addEventListener('keydown', function (e) {
      if (e.key === 'Escape' && !menu.hidden) { setOpen(false); toggle.focus(); }
    });
  }
  // dark mode: stored in a cookie so the server renders it without a flash
  var sw = document.getElementById('theme-switch');
  var root = document.documentElement;
  if (sw) {
    sw.addEventListener('click', function () {
      var next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      var apply = function () {
        root.dataset.theme = next;
        sw.setAttribute('aria-checked', String(next === 'dark'));
      };
      document.cookie = 'theme=' + next + '; Path=/; Max-Age=31536000; SameSite=Lax' +
        (location.protocol === 'https:' ? '; Secure' : '');
      if (!document.startViewTransition || window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
        apply();
        return;
      }
      document.startViewTransition(apply).ready.then(function () {
        var r = Math.hypot(window.innerWidth, window.innerHeight);
        root.animate(
          { clipPath: ['circle(0px at 100% 0)', 'circle(' + r + 'px at 100% 0)'] },
          { duration: 550, easing: 'ease-in-out', pseudoElement: '::view-transition-new(root)' });
      }).catch(function () {});
    });
  }
  // change-password dialog
  var dlg = document.getElementById('pw-dialog');
  if (dlg) {
    var form = dlg.querySelector('form');
    document.querySelectorAll('.pw-open').forEach(function (b) {
      b.addEventListener('click', function () {
        form.reset();
        form.action = b.dataset.action;
        document.getElementById('pw-user').textContent = b.dataset.username;
        dlg.showModal();
      });
    });
    dlg.querySelector('[data-close]').addEventListener('click', function () { dlg.close(); });
  }
})();
