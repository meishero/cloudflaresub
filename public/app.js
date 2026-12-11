const form = document.getElementById('generator-form');
const submitBtn = document.getElementById('submitBtn');
const fillDemoBtn = document.getElementById('fillDemoBtn');
const resultSection = document.getElementById('resultSection');
const warningBox = document.getElementById('warningBox');
const previewBody = document.getElementById('previewBody');

const autoUrl = document.getElementById('autoUrl');
const rawUrl = document.getElementById('rawUrl');
const clashUrl = document.getElementById('clashUrl');
const surgeUrl = document.getElementById('surgeUrl');
const emptyState = document.getElementById('emptyState');

const qrModal = document.getElementById('qrModal');
const qrCanvas = document.getElementById('qrCanvas');
const qrText = document.getElementById('qrText');
const closeQrModal = document.getElementById('closeQrModal');

const demoVmess = [
  'vmess://ewogICJ2IjogIjIiLAogICJwcyI6ICJkZW1vLXdzLXRscyIsCiAgImFkZCI6ICJlZGdlLmV4YW1wbGUuY29tIiwKICAicG9ydCI6ICI0NDMiLAogICJpZCI6ICIwMDAwMDAwMC0wMDAwLTQwMDAtODAwMC0wMDAwMDAwMDAwMDEiLAogICJzY3kiOiAiYXV0byIsCiAgIm5ldCI6ICJ3cyIsCiAgInRscyI6ICJ0bHMiLAogICJwYXRoIjogIi93cyIsCiAgImhvc3QiOiAiZWRnZS5leGFtcGxlLmNvbSIsCiAgInNuaSI6ICJlZGdlLmV4YW1wbGUuY29tIiwKICAiZnAiOiAiY2hyb21lIiwKICAiYWxwbiI6ICJoMixodHRwLzEuMSIKfQ=='
].join('\n');

const demoIps = [
  '104.16.1.2#HK-01',
  '104.17.2.3#HK-02',
  '104.18.3.4:2053#US-Edge'
].join('\n');

const preferredListUrl =
  'https://raw.githubusercontent.com/meishero/cf-bestip/refs/heads/main/best_ip_dianxin.txt';

const preferredIpsInput = document.getElementById('preferredIps');
const expandUrlBtn = document.getElementById('expandUrlBtn');
const fillUrlBtn = document.getElementById('fillUrlBtn');
const urlExpandStatus = document.getElementById('urlExpandStatus');
// 面板已由 /admin 登录态保护，接口直接走相对路径（依赖页面里的 <base>）
function apiPath(path) {
  return path.replace(/^\//, '');
}

function fillResultUrls(urls) {
  autoUrl.value = urls.auto;
  rawUrl.value = urls.raw;
  document.getElementById('rocketUrl').value = urls.raw;
  clashUrl.value = urls.clash;
  surgeUrl.value = urls.surge;
  emptyState.classList.add('hidden');
}

// 打开面板时，回显上次保存的配置
async function loadSavedConfig() {
  try {
    const response = await fetch(apiPath('/api/config'));
    if (!response.ok) {
      if (response.status === 401) {
        urlExpandStatus.textContent = '登录状态已失效，请重新打开 /admin 登录。';
        location.href = '/admin';
      }
      return;
    }
    const data = await response.json();
    if (!data.ok) return;

    if (data.config) {
      document.getElementById('nodeLinks').value = data.config.nodeLinks || '';
      preferredIpsInput.value = data.config.preferredIps || '';
      document.getElementById('namePrefix').value = data.config.namePrefix || '';
      document.getElementById('keepOriginalHost').checked =
        data.config.keepOriginalHost !== false;
      fillResultUrls(data.urls);
      urlExpandStatus.textContent = data.config.updatedAt
        ? `已载入 ${new Date(data.config.updatedAt).toLocaleString()} 保存的配置。`
        : '已载入保存的配置。';
    } else if (data.urls) {
      fillResultUrls(data.urls);
    }
  } catch {
    // 静默失败，不影响手动填写
  }
}

loadSavedConfig();

function isHttpUrl(value) {
  try {
    const parsed = new URL(String(value).trim());
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function normalizeListUrl(value) {
  const raw = String(value || '').trim();
  try {
    const parsed = new URL(raw);
    if (parsed.hostname === 'github.com' && parsed.pathname.includes('/blob/')) {
      parsed.hostname = 'raw.githubusercontent.com';
      parsed.pathname = parsed.pathname.replace('/blob/', '/');
      return parsed.toString();
    }
  } catch {}
  return raw;
}

function cleanAddressLines(text) {
  return String(text || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !/^[#;]/.test(line) && !/^\/\//.test(line));
}

function dedupeEndpoints(lines) {
  const seen = new Set();
  const result = [];
  for (const line of lines) {
    const [raw] = String(line).split('#');
    const value = (raw || '').trim();
    const match = value.match(/^(.*?)(?::(\d+))?$/);
    const key = `${match?.[1] || value}:${match?.[2] || ''}`;
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(line);
  }
  return result;
}

fillDemoBtn.addEventListener('click', () => {
  document.getElementById('nodeLinks').value = demoVmess;
  preferredIpsInput.value = demoIps;
  document.getElementById('namePrefix').value = 'CF';
  document.getElementById('keepOriginalHost').checked = true;
  urlExpandStatus.textContent = '';
});

fillUrlBtn.addEventListener('click', () => {
  document.getElementById('nodeLinks').value = demoVmess;
  preferredIpsInput.value = preferredListUrl;
  document.getElementById('namePrefix').value = 'CF';
  document.getElementById('keepOriginalHost').checked = true;
  urlExpandStatus.textContent = `已填入列表链接：${preferredListUrl}`;
});

expandUrlBtn.addEventListener('click', async () => {
  const lines = preferredIpsInput.value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
  const urls = lines.filter(isHttpUrl);

  if (!urls.length) {
    urlExpandStatus.textContent = '没有检测到 http(s) 列表链接。';
    return;
  }

  expandUrlBtn.disabled = true;
  expandUrlBtn.textContent = '展开中...';
  urlExpandStatus.textContent = '';

  try {
    const fetched = [];
    for (const url of urls) {
      const response = await fetch(normalizeListUrl(url));
      if (!response.ok) throw new Error(`${url} 拉取失败：HTTP ${response.status}`);
      fetched.push(...cleanAddressLines(await response.text()));
    }

    const manual = lines.filter(
      (line) => !isHttpUrl(line) && !/^[#;]/.test(line) && !/^\/\//.test(line),
    );
    const merged = dedupeEndpoints([...manual, ...fetched]);
    preferredIpsInput.value = merged.join('\n');
    urlExpandStatus.textContent = `已展开 ${fetched.length} 行，合并去重后共 ${merged.length} 个优选地址。`;
  } catch (error) {
    urlExpandStatus.textContent = error.message || '展开失败';
  } finally {
    expandUrlBtn.disabled = false;
    expandUrlBtn.textContent = '展开列表 URL';
  }
});

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  warningBox.classList.add('hidden');
  previewBody.innerHTML = '';

  const payload = {
    nodeLinks: document.getElementById('nodeLinks').value,
    preferredIps: document.getElementById('preferredIps').value,
    namePrefix: document.getElementById('namePrefix').value,
    keepOriginalHost: document.getElementById('keepOriginalHost').checked,
  };

  // 节点框可以为空，前提是优选框里有 $$ 外部订阅
  const hasExternalSub = /^\s*\$\$/m.test(payload.preferredIps);
  if (!payload.nodeLinks.trim() && !hasExternalSub) {
    warningBox.textContent = '请至少粘贴一个节点链接，或在优选框里写一行 $$ 外部订阅。';
    warningBox.classList.remove('hidden');
    return;
  }

  submitBtn.disabled = true;
  submitBtn.textContent = '保存中...';

  try {
    const response = await fetch(apiPath('/api/generate'), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
      },
      body: JSON.stringify(payload),
    });

    const data = await response.json();
    if (!response.ok || !data.ok) {
      throw new Error(data.error || '保存失败');
    }

    fillResultUrls(data.urls);

    document.getElementById('statInputNodes').textContent = data.counts.inputNodes;
    document.getElementById('statEndpoints').textContent = data.counts.preferredEndpoints;
    document.getElementById('statOutputNodes').textContent = data.counts.outputNodes;

    previewBody.innerHTML = data.preview
      .map(
        (item) => `
          <tr>
            <td>${escapeHtml(item.name)}</td>
            <td>${escapeHtml(item.type)}</td>
            <td>${escapeHtml(item.server)}</td>
            <td>${escapeHtml(String(item.port))}</td>
            <td>${escapeHtml(item.host || '-')}</td>
            <td>${escapeHtml(item.sni || '-')}</td>
          </tr>`,
      )
      .join('');

    const notes = ['配置已保存，订阅链接固定不变。'];
    if (data.counts && data.counts.externalSubs) {
      notes.push(
        `已并入 ${data.counts.externalSubs} 个外部订阅，贡献 ${data.counts.externalNodes} 个节点。`,
      );
    }
    if (Array.isArray(data.warnings) && data.warnings.length) {
      notes.push(...data.warnings);
    }
    warningBox.textContent = notes.join('\n');
    warningBox.classList.remove('hidden');

    resultSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
  } catch (error) {
    warningBox.textContent = error.message || '请求失败';
    warningBox.classList.remove('hidden');
  } finally {
    submitBtn.disabled = false;
    submitBtn.textContent = '保存并生成';
  }
});

document.addEventListener('click', async (event) => {
  const copyButton = event.target.closest('[data-copy-target]');
  if (copyButton) {
    const input = document.getElementById(copyButton.dataset.copyTarget);
    if (!input?.value) {
      return;
    }
    try {
      await navigator.clipboard.writeText(input.value);
      const originalText = copyButton.textContent;
      copyButton.textContent = '已复制';
      setTimeout(() => {
        copyButton.textContent = originalText;
      }, 1200);
    } catch {
      input.select();
      document.execCommand('copy');
    }
    return;
  }

  const qrButton = event.target.closest('[data-qrcode-target]');
  if (qrButton) {
    warningBox.classList.add('hidden');

    const input = document.getElementById(qrButton.dataset.qrcodeTarget);
    if (!input?.value) {
      warningBox.textContent = '请先生成订阅链接，再显示二维码。';
      warningBox.classList.remove('hidden');
      return;
    }

    if (!window.QRCode) {
      warningBox.textContent = '二维码组件加载失败，请刷新页面后重试。';
      warningBox.classList.remove('hidden');
      return;
    }

    qrCanvas.innerHTML = '';
    qrText.textContent = input.value;
    qrModal.classList.remove('hidden');
    qrModal.setAttribute('aria-hidden', 'false');

    new window.QRCode(qrCanvas, {
      text: input.value,
      width: 220,
      height: 220,
      correctLevel: window.QRCode.CorrectLevel.M,
    });
    return;
  }

  if (event.target.closest('[data-close-modal="true"]')) {
    closeQrDialog();
  }
});

closeQrModal.addEventListener('click', closeQrDialog);

function closeQrDialog() {
  qrModal.classList.add('hidden');
  qrModal.setAttribute('aria-hidden', 'true');
  qrCanvas.innerHTML = '';
}

function escapeHtml(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}
