/**
 * Client-side interactions for CipherVault:
 * - Theme toggle persisted via /api/theme
 * - Drag-and-drop file upload zone with file size preview
 * - Password visibility toggle
 * - Cryptographically strong password generator via /api/generate-password
 * - Live password strength indicator
 */

document.addEventListener("DOMContentLoaded", () => {
  // 1. Theme toggle
  const themeBtn = document.getElementById("themeToggleBtn");
  if (themeBtn) {
    themeBtn.addEventListener("click", async () => {
      const root = document.documentElement;
      const current = root.getAttribute("data-theme") || "Dark";
      const next = current === "Dark" ? "Light" : "Dark";
      root.setAttribute("data-theme", next);
      updateThemeIcon(next);
      try {
        await fetch("/api/theme", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ theme: next }),
        });
      } catch (_err) {
        // Non-fatal UI fallback
      }
    });
    updateThemeIcon(document.documentElement.getAttribute("data-theme") || "Dark");
  }

  function updateThemeIcon(theme) {
    const icon = document.getElementById("themeIcon");
    if (!icon) return;
    icon.textContent = theme === "Dark" ? "☀" : "☾";
    if (themeBtn) {
      themeBtn.setAttribute(
        "title",
        theme === "Dark" ? "Switch to light mode" : "Switch to dark mode"
      );
    }
  }

  // 2. Drag-and-drop file selection
  const dropzone = document.getElementById("fileDropzone");
  const fileInput = document.getElementById("fileInput");
  const previewBox = document.getElementById("filePreview");
  const previewName = document.getElementById("filePreviewName");
  const previewMeta = document.getElementById("filePreviewMeta");
  const clearFileBtn = document.getElementById("clearFileBtn");

  function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, idx);
    return idx === 0 ? `${bytes} B` : `${val.toFixed(2)} ${units[idx]}`;
  }

  function renderSelectedFile(file) {
    if (!previewBox || !file) return;
    previewName.textContent = file.name;
    previewMeta.textContent = `${formatBytes(file.size)} · ${file.type || "Binary / Document"}`;
    previewBox.classList.remove("d-none");
    if (dropzone) dropzone.classList.add("d-none");
  }

  if (dropzone && fileInput) {
    dropzone.addEventListener("click", () => fileInput.click());

    ["dragenter", "dragover"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.add("drag-over");
      });
    });

    ["dragleave", "drop"].forEach((evt) => {
      dropzone.addEventListener(evt, (e) => {
        e.preventDefault();
        dropzone.classList.remove("drag-over");
      });
    });

    dropzone.addEventListener("drop", (e) => {
      if (e.dataTransfer && e.dataTransfer.files.length > 0) {
        fileInput.files = e.dataTransfer.files;
        renderSelectedFile(e.dataTransfer.files[0]);
      }
    });

    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files.length > 0) {
        renderSelectedFile(fileInput.files[0]);
      }
    });
  }

  if (clearFileBtn && fileInput && previewBox && dropzone) {
    clearFileBtn.addEventListener("click", () => {
      fileInput.value = "";
      previewBox.classList.add("d-none");
      dropzone.classList.remove("d-none");
    });
  }

  // 3. Password visibility toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const hidden = input.type === "password";
      input.type = hidden ? "text" : "password";
      btn.textContent = hidden ? "Hide" : "Show";
    });
  });

  // 4. Strong password generator
  const genBtn = document.getElementById("generatePasswordBtn");
  const pwdInput = document.getElementById("passwordInput");
  const confirmPwdInput = document.getElementById("confirmPasswordInput");
  const copyBtn = document.getElementById("copyPasswordBtn");

  if (genBtn && pwdInput) {
    genBtn.addEventListener("click", async () => {
      genBtn.disabled = true;
      try {
        const res = await fetch("/api/generate-password?length=20");
        if (res.ok) {
          const data = await res.json();
          pwdInput.value = data.password;
          pwdInput.type = "text";
          const pwdToggle = document.querySelector('[data-toggle-password="passwordInput"]');
          if (pwdToggle) pwdToggle.textContent = "Hide";
          if (confirmPwdInput) {
            confirmPwdInput.value = data.password;
          }
          updatePasswordStrength(data.password);
          if (copyBtn) copyBtn.classList.remove("d-none");
        }
      } finally {
        genBtn.disabled = false;
      }
    });
  }

  if (copyBtn && pwdInput) {
    copyBtn.addEventListener("click", async () => {
      if (!pwdInput.value) return;
      try {
        await navigator.clipboard.writeText(pwdInput.value);
        const orig = copyBtn.textContent;
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = orig;
        }, 1500);
      } catch (_err) {
        // Clipboard API may be unavailable in non-HTTPS contexts
      }
    });
  }

  // 5. Password strength meter
  const strengthBar = document.getElementById("strengthBar");
  const strengthLabel = document.getElementById("strengthLabel");

  function updatePasswordStrength(val) {
    if (!strengthBar || !strengthLabel) return;
    let score = 0;
    if (val.length >= 8) score += 25;
    if (val.length >= 14) score += 15;
    if (/[a-z]/.test(val) && /[A-Z]/.test(val)) score += 20;
    if (/\d/.test(val)) score += 20;
    if (/[^a-zA-Z0-9]/.test(val)) score += 20;

    strengthBar.style.width = `${score}%`;
    if (!val) {
      strengthLabel.textContent = "Use at least 8 characters with letters, numbers, and symbols.";
      strengthBar.style.backgroundColor = "transparent";
    } else if (score < 45) {
      strengthLabel.textContent = "Weak — add length, numbers, and symbols.";
      strengthBar.style.backgroundColor = "#f43f5e";
    } else if (score < 75) {
      strengthLabel.textContent = "Moderate — add more characters or symbols.";
      strengthBar.style.backgroundColor = "#f59e0b";
    } else {
      strengthLabel.textContent = "Strong — ready for AES-256-GCM key derivation.";
      strengthBar.style.backgroundColor = "#10b981";
    }
  }

  if (pwdInput && strengthBar) {
    pwdInput.addEventListener("input", () => updatePasswordStrength(pwdInput.value));
  }
});
