document.getElementById('check-btn').addEventListener('click', async () => {

  const resultBox = document.getElementById('result-box');
  const resultIcon = document.getElementById('result-icon');
  const resultTitle = document.getElementById('result-title');
  const resultConfidence = document.getElementById('result-confidence');
  const resultWarning = document.getElementById('result-warning');
  const urlDisplay = document.getElementById('url-display');

  // Show loading
  resultBox.style.display = 'block';
  resultBox.className = 'result-box checking';
  resultIcon.textContent = '⏳';
  resultTitle.textContent = 'Analyzing...';
  resultConfidence.textContent = 'Checking 3 layers of protection';
  resultWarning.textContent = '';

  // Get current tab URL
  const [tab] = await chrome.tabs.query({
    active: true,
    currentWindow: true
  });
  const currentURL = tab.url;

  urlDisplay.textContent = 'Checking: ' +
    (currentURL.length > 50 ? currentURL.substring(0, 50) + '...' : currentURL);

  try {
    const response = await fetch('http://localhost:5000/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: currentURL })
    });

    const data = await response.json();
    console.log('Server response:', data);

    // Build layers info text
    const mlStatus = data.phishing_probability > 50 ? '🚨 Suspicious' : '✅ Clean';
    const domainStatus = data.domain_age_message || 'N/A';
    const blacklistStatus = data.blacklist_message || 'N/A';

    if (data.prediction === 'phishing') {
      resultBox.className = 'result-box phishing';
      resultIcon.textContent = '🚨';
      resultTitle.textContent = 'PHISHING DETECTED!';
      resultConfidence.textContent = `Confidence: ${data.confidence}%`;
      resultWarning.innerHTML = `
        <div style="text-align:left; margin-top:8px; font-size:11px;">
          <div>🤖 ML Model &nbsp;: ${mlStatus}</div>
          <div>📅 Domain &nbsp;&nbsp;&nbsp;: ${domainStatus}</div>
          <div>🔍 Blacklist : ${blacklistStatus}</div>
          <div style="margin-top:8px; color:#ff6666;">
            ⚠️ Do NOT enter personal info!
          </div>
        </div>
      `;
    } else {
      resultBox.className = 'result-box safe';
      resultIcon.textContent = '✅';
      resultTitle.textContent = 'This Page Looks Safe';
      resultConfidence.textContent = `Confidence: ${data.confidence}%`;
      resultWarning.innerHTML = `
        <div style="text-align:left; margin-top:8px; font-size:11px;">
          <div>🤖 ML Model &nbsp;: ${mlStatus}</div>
          <div>📅 Domain &nbsp;&nbsp;&nbsp;: ${domainStatus}</div>
          <div>🔍 Blacklist : ${blacklistStatus}</div>
        </div>
      `;
    }

  } catch (error) {
    resultBox.className = 'result-box phishing';
    resultIcon.textContent = '❌';
    resultTitle.textContent = 'Connection Error';
    resultConfidence.textContent = 'Make sure Flask server is running!';
    resultWarning.textContent = 'Run: python app.py';
  }
});