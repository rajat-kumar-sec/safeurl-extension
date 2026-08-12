const keyInput = document.getElementById('key');
const saveBtn = document.getElementById('save');
const clearBtn = document.getElementById('clear');
const msg = document.getElementById('save-msg');

(async () => {
  const { apiKey } = await chrome.storage.local.get(['apiKey']);
  if (apiKey) keyInput.value = apiKey;
})();

saveBtn.addEventListener('click', async () => {
  const v = keyInput.value.trim();
  await chrome.storage.local.set({ apiKey: v });
  if (!v) return;
  msg.style.display = 'block';
  setTimeout(() => { msg.style.display = 'none'; }, 2000);
});

clearBtn.addEventListener('click', async () => {
  await chrome.storage.local.remove('apiKey');
  keyInput.value = '';
});