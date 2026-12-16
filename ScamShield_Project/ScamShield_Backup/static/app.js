
const input = document.getElementById("message");
const count = document.getElementById("count");
const result = document.getElementById("result");
const errorBox = document.getElementById("error");

let latestReport = null;

// Character counter
input.addEventListener("input", () => {
    count.textContent = `${input.value.length} / 5000`;
});

// Sample message
document.getElementById("sampleBtn").addEventListener("click", () => {
    input.value =
        "URGENT! Your bank account will be blocked today. Verify your KYC immediately and share your OTP to claim your cashback: http://bit.ly/example";

    input.dispatchEvent(new Event("input"));
});

// Clear input
document.getElementById("clearBtn").addEventListener("click", () => {
    input.value = "";
    input.dispatchEvent(new Event("input"));

    result.classList.add("hidden");
    errorBox.textContent = "";
    latestReport = null;
});

// Analyze message
document.getElementById("analyzeBtn").addEventListener("click", async () => {
    errorBox.textContent = "";

    const text = input.value.trim();

    if (!text) {
        errorBox.textContent = "Please paste a message or URL first.";
        return;
    }

    const button = document.getElementById("analyzeBtn");

    button.disabled = true;
    button.textContent = "Analyzing...";

    try {
        const response = await fetch("/api/analyze", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ text })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Could not analyze input.");
        }

        // Save the complete result for PDF generation
        latestReport = {
            input_text: text,
            score: data.score,
            label: data.label,
            reasons: data.reasons,
            advice: data.advice
        };

        showResult(data);
        await loadHistory();

    } catch (err) {
        errorBox.textContent = err.message;
    } finally {
        button.disabled = false;
        button.innerHTML = 'Analyze message <span>→</span>';
    }
});

// Display analysis result
function showResult(data) {
    result.classList.remove("hidden");

    document.getElementById("score").textContent = data.score;

    document.getElementById("riskLabel").textContent = data.label;

    document.getElementById("riskSummary").textContent =
        data.label === "High Risk"
            ? "Several strong warning signals were found."
            : data.label === "Medium Risk"
                ? "Some warning signals need your attention."
                : "Few configured warning signals were found.";

    document.getElementById("scoreRing").style.background =
        `conic-gradient(${
            data.score >= 55
                ? "#ff6d78"
                : data.score >= 25
                    ? "#f5c96b"
                    : "#54d6d0"
        } ${data.score * 3.6}deg, #25364b 0deg)`;

    const pill = document.getElementById("riskPill");

    pill.textContent = data.label.toUpperCase();

    pill.className =
        "pill " +
        (data.score >= 55
            ? "high"
            : data.score >= 25
                ? "medium"
                : "low");

    const list = document.getElementById("reasons");

    list.replaceChildren();

    data.reasons.forEach(reason => {
        const li = document.createElement("li");
        li.textContent = reason;
        list.appendChild(li);
    });

    document.getElementById("advice").textContent = data.advice;

    result.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

// PDF DOWNLOAD FUNCTION
document.getElementById("downloadReport").addEventListener("click", async () => {

    const button = document.getElementById("downloadReport");

    if (!latestReport) {
        alert("Please analyze a message before downloading the report.");
        return;
    }

    button.disabled = true;
    button.textContent = "Generating PDF...";

    try {
        const response = await fetch("/api/report", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify(latestReport)
        });

        if (!response.ok) {
            let message = "Unable to generate PDF.";

            try {
                const errorData = await response.json();
                message = errorData.error || message;
            } catch (_) {
                // Keep default error message
            }

            throw new Error(message);
        }

        const blob = await response.blob();

        if (blob.size === 0 || blob.type !== "application/pdf") {
            throw new Error("The server did not return a valid PDF.");
        }

        const url = window.URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;
        link.download = "ScamShield_Security_Report.pdf";

        document.body.appendChild(link);
        link.click();
        link.remove();

        window.URL.revokeObjectURL(url);

    } catch (error) {
        alert("PDF Download Failed: " + error.message);
        console.error("PDF download error:", error);

    } finally {
        button.disabled = false;
        button.innerHTML = '<span>↓</span> Download Security Report (PDF)';
    }
});

// Load analysis history
async function loadHistory() {
    const container = document.getElementById("historyList");

    try {
        const response = await fetch("/api/history");

        if (!response.ok) {
            throw new Error("History request failed");
        }

        const rows = await response.json();

        container.replaceChildren();

        if (!rows.length) {
            const message = document.createElement("p");
            message.className = "muted";
            message.textContent =
                "No scans yet. Try analyzing a sample message.";

            container.appendChild(message);
            return;
        }

        rows.forEach(row => {
            const item = document.createElement("div");
            item.className = "history-item";

            const left = document.createElement("div");

            const p = document.createElement("p");
            p.textContent = row.input_text;

            const small = document.createElement("small");
            small.textContent = row.created_at.replace("T", " ");

            left.append(p, small);

            const tag = document.createElement("span");

            tag.className =
                "tag " + row.label.toLowerCase().replace(" ", "-");

            tag.textContent = `${row.label} · ${row.score}/100`;

            item.append(left, tag);

            container.appendChild(item);
        });

    } catch (error) {
        container.textContent =
            "History is temporarily unavailable.";

        console.error("History error:", error);
    }
}

// Refresh history
document.getElementById("refreshBtn").addEventListener(
    "click",
    loadHistory
);

// Initial history load
loadHistory();
