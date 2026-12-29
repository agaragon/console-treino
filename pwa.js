// Só na versão hospedada: registra o service worker e oferece a instalação.
{
  const btn = document.getElementById('install');
  let ask = null;
  if ('serviceWorker' in navigator && window.isSecureContext && location.protocol !== 'file:')
    navigator.serviceWorker.register('sw.js').catch(err => console.warn('Modo offline indisponível:', err));
  addEventListener('beforeinstallprompt', ev => { ev.preventDefault(); ask = ev; btn.hidden = false; });
  addEventListener('appinstalled', () => { ask = null; btn.hidden = true; });
  btn.addEventListener('click', async () => {
    if (!ask) return;
    const ev = ask;
    ask = null; btn.hidden = true;
    await ev.prompt();
  });
}
