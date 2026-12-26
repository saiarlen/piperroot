const copyStatus = document.querySelector('#copy-status');

for (const button of document.querySelectorAll('[data-copy]')) {
  const command = document.getElementById(button.dataset.copy);
  const help = document.getElementById(button.dataset.copy + '-help');
  const originalLabel = button.textContent;
  const accessibleLabel = button.getAttribute('aria-label');
  let reset;
  button.hidden = false;

  button.addEventListener('click', async () => {
    clearTimeout(reset);
    button.textContent = originalLabel;
    button.setAttribute('aria-label', accessibleLabel);
    help.hidden = true;
    try {
      await navigator.clipboard.writeText(command.textContent.trim());
      button.textContent = 'Copied';
      button.setAttribute('aria-label', 'Copied. ' + accessibleLabel);
      copyStatus.textContent = 'Command copied to the clipboard.';
      reset = setTimeout(() => {
        button.textContent = originalLabel;
        button.setAttribute('aria-label', accessibleLabel);
      }, 2200);
    } catch {
      const selection = window.getSelection();
      if (selection) {
        const range = document.createRange();
        range.selectNodeContents(command);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      help.hidden = false;
      copyStatus.textContent = help.textContent;
    }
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
