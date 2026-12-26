const copyStatus = document.querySelector('#copy-status');

for (const button of document.querySelectorAll('[data-copy]')) {
  const command = document.getElementById(button.dataset.copy);
  const originalLabel = button.textContent;
  let reset;
  button.hidden = false;

  button.addEventListener('click', async () => {
    clearTimeout(reset);
    try {
      await navigator.clipboard.writeText(command.textContent.trim());
      button.textContent = 'Copied';
      copyStatus.textContent = 'Command copied to the clipboard.';
    } catch {
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(command);
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = 'Selected';
      copyStatus.textContent = 'Command selected. Use your usual copy shortcut.';
    }
    reset = setTimeout(() => {
      button.textContent = originalLabel;
    }, 2200);
  });
}

const tabList = document.querySelector('.preview-tabs');
const tabs = Array.from(tabList.querySelectorAll('[role="tab"]'));
const panels = tabs.map(tab => document.getElementById(tab.getAttribute('aria-controls')));

function selectTab(index) {
  for (const [position, tab] of tabs.entries()) {
    const selected = position === index;
    tab.setAttribute('aria-selected', selected);
    tab.tabIndex = selected ? 0 : -1;
    panels[position].hidden = !selected;
  }
}

for (const [index, tab] of tabs.entries()) {
  panels[index].setAttribute('role', 'tabpanel');
  panels[index].setAttribute('aria-labelledby', tab.id);
  panels[index].tabIndex = 0;
  tab.addEventListener('click', () => selectTab(index));
  tab.addEventListener('keydown', event => {
    let next;
    switch (event.key) {
      case 'ArrowRight': next = (index + 1) % tabs.length; break;
      case 'ArrowLeft': next = (index + tabs.length - 1) % tabs.length; break;
      case 'Home': next = 0; break;
      case 'End': next = tabs.length - 1; break;
      default: return;
    }
    event.preventDefault();
    selectTab(next);
    tabs[next].focus();
  });
}
tabList.hidden = false;
