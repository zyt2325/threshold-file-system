"use strict";

for (const input of document.querySelectorAll("[data-file-input]")) {
  input.addEventListener("change", () => {
    const label = input.closest("label");
    const output = label ? label.querySelector("[data-file-name]") : null;
    if (!output) return;
    const names = Array.from(input.files || []).map((file) => file.name);
    output.textContent = names.length ? `已选择 ${names.length} 份：${names.join("、")}` : "尚未选择文件。";
  });
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.addEventListener("click", async () => {
    const text = button.dataset.copy || "";
    try {
      await navigator.clipboard.writeText(text);
    } catch (_) {
      const area = document.createElement("textarea");
      area.value = text;
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    const previous = button.textContent;
    button.textContent = "已复制";
    button.classList.add("copied");
    window.setTimeout(() => {
      button.textContent = previous;
      button.classList.remove("copied");
    }, 1600);
  });
}
