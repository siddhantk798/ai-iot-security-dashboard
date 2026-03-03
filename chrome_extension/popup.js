document.getElementById("scanBtn").addEventListener("click", async () => {

    const resultDiv = document.getElementById("result");
    resultDiv.innerHTML = "Scanning...";
    resultDiv.className = "";

    let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    let currentUrl = tab.url;

    try {
        const response = await fetch("http://127.0.0.1:5000/scan_url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: currentUrl })
        });

        const data = await response.json();

        if (data.risk === "HIGH RISK") {
            resultDiv.innerHTML = "🚨 HIGH RISK<br><br>" + data.reasons.join("<br>");
            resultDiv.className = "danger";
        } else {
            resultDiv.innerHTML = "✅ SAFE";
            resultDiv.className = "safe";
        }

    } catch (error) {
        resultDiv.innerHTML = "❌ Cannot connect to server.";
        resultDiv.className = "danger";
    }

});