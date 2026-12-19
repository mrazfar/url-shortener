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
})();
