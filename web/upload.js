// For the start page: the drop zone, and what happens after a button is pressed.
// Only the start page loads this. Without JavaScript the forms still work, but without messages.
"use strict";

// The server gives up on an upload after 60 seconds, so its own message normally comes first.
const SECONDS_WITHOUT_PROGRESS = 75;

const progress = document.getElementById("progress");
const buttons = document.querySelectorAll("button");

function show(message, isError) {
  progress.textContent = message; // never as HTML
  progress.className = isError ? "progress error" : "progress";
  progress.hidden = !message;
  if (message) progress.scrollIntoView({ block: "nearest" });
}

function finish(message) {
  for (const button of buttons) button.disabled = false;
  show(message, true);
}

function send(form) {
  const request = new XMLHttpRequest();
  const hasFile = Boolean(form.querySelector("input[type=file]"));
  let timer;
  const restartTimer = () => {
    clearTimeout(timer);
    timer = setTimeout(() => {
      request.abort();
      finish("This took too long and was stopped. The connection may be slow. Please try again.");
    }, SECONDS_WITHOUT_PROGRESS * 1000);
  };

  request.upload.onprogress = (event) => {
    restartTimer();
    if (hasFile && event.lengthComputable && event.loaded < event.total) {
      show(`Uploading... ${Math.floor((100 * event.loaded) / event.total)}%`);
    }
  };
  request.upload.onload = () => {
    if (hasFile) show("Uploading... The file is sent. Waiting for the report.");
  };
  request.onerror = () => {
    clearTimeout(timer);
    finish("The connection failed, or the file could not be read. Please try again.");
  };
  request.onload = () => {
    clearTimeout(timer);
    const address = new URL(request.responseURL);
    if (request.status === 200 && address.pathname.startsWith("/report/")) {
      show("Done. Opening the report...");
      location.assign(address.pathname);
      return;
    }
    // Our own error pages have the reason in the first paragraph. Cloudflare's pages do not count.
    const page = new DOMParser().parseFromString(request.responseText, "text/html");
    const reason = page.querySelector("p[data-reason]");
    finish(
      reason
        ? reason.textContent
        : `The server did not answer properly (code ${request.status}). Please try again.`,
    );
  };

  for (const button of buttons) button.disabled = true;
  show(hasFile ? "Uploading..." : "Analysing the sample...");
  restartTimer();
  request.open("POST", form.action);
  request.send(hasFile ? new FormData(form) : null);
}

for (const form of document.querySelectorAll("form")) {
  form.noValidate = true; // our own messages below are clearer, and stay on the page
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const missing = form.querySelector(":invalid");
    if (missing) {
      show(
        missing.type === "file"
          ? "Choose a capture file first."
          : "Tick the box first: you must be allowed to analyse this capture.",
        true,
      );
      missing.focus();
      return;
    }
    send(form);
  });
}

// The drop zone: show the name of the chosen file. The file field covers the zone, so clicking and the
// keyboard work without any code here.
const zone = document.getElementById("zone");
const field = document.getElementById("capture");
const chosen = document.getElementById("chosen");
const invitation = chosen.textContent;

function showChosen() {
  const file = field.files[0];
  const size = file && (file.size < 1e6 ? "less than 1 MB" : `${Math.round(file.size / 1e6)} MB`);
  chosen.textContent = file ? `${file.name} (${size})` : invitation;
  zone.classList.toggle("chosen", Boolean(file));
}

zone.classList.add("ready");
field.addEventListener("change", showChosen);

// A file dropped beside the zone would otherwise replace this page.
window.addEventListener("dragover", (event) => {
  event.preventDefault();
  zone.classList.toggle("over", zone.contains(event.target));
});
window.addEventListener("dragleave", () => zone.classList.remove("over"));
window.addEventListener("drop", (event) => {
  event.preventDefault();
  zone.classList.remove("over");
  if (!zone.contains(event.target) || buttons[0].disabled) return; // disabled: already sending
  if (event.dataTransfer.files.length !== 1) {
    show("Drop one capture file at a time.", true);
    return;
  }
  field.files = event.dataTransfer.files;
  show("");
  showChosen();
});

// Coming back with the back button: start fresh.
window.addEventListener("pageshow", () => {
  for (const button of buttons) button.disabled = false;
  show("");
  showChosen();
});
