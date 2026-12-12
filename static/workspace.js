const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
if (!reduceMotion && 'IntersectionObserver' in window) {
  document.documentElement.classList.add('motion-enabled');
  const observer = new IntersectionObserver((entries) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.remove('waiting');
        entry.target.classList.add('visible');
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.08 });
  document.querySelectorAll('.reveal').forEach((element) => {
    if (element.getBoundingClientRect().top > window.innerHeight) {
      element.classList.add('waiting');
    }
    observer.observe(element);
  });
}
let refreshPending = false;
function updateCountdowns() {
  document.querySelectorAll('[data-countdown]').forEach((element) => {
    const remaining = Number(element.dataset.countdown) - Math.floor(Date.now() / 1000);
    if (remaining <= 0) {
      element.textContent = 'Expired';
      if (!refreshPending) {
        refreshPending = true;
        window.setTimeout(() => window.location.reload(), 500);
      }
      return;
    }
    const hours = Math.floor(remaining / 3600);
    const minutes = Math.floor((remaining % 3600) / 60);
    const seconds = remaining % 60;
    element.textContent = (hours ? hours + 'h ' : '') + minutes + 'm ' + seconds + 's remaining';
    const badge = element.parentElement.querySelector('.badge');
    if (remaining <= 600 && badge) badge.textContent = 'Expiring soon';
  });
}
updateCountdowns();
window.setInterval(updateCountdowns, 1000);

const directorySearch = document.querySelector('[data-directory-search]');
if (directorySearch) {
  directorySearch.addEventListener('input', () => {
    const query = directorySearch.value.trim().toLowerCase();
    let matches = 0;
    document.querySelectorAll('[data-directory-entry]').forEach((entry) => {
      const visible = entry.textContent.toLowerCase().includes(query);
      entry.hidden = !visible;
      if (visible) matches += 1;
    });
    document.querySelector('[data-directory-empty]').hidden = matches > 0;
  });
}
