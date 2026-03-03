chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {

    if (changeInfo.status === "complete" && tab.url) {

        console.log("Scanning:", tab.url);

        fetch("http://127.0.0.1:5000/scan_url", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ url: tab.url })
        })
        .then(response => response.json())
        .then(data => {
            console.log("Result:", data);
        })
        .catch(error => {
            console.log("Error:", error);
        });
    }
});