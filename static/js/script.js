/**
 * Client-side interactions for CipherVault:
 * - Theme toggle persisted via /api/theme
 * - Drag-and-drop file upload zone with file size preview
 * - Password visibility toggle
 * - Cryptographically strong password generator via /api/generate-password
 * - Live password strength indicator
 */

document.addEventListener("DOMContentLoaded", () => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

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
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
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

  // 6. Password Generator & Zero-Knowledge Vault page (/passwords)
  const modeRandomBtn = document.getElementById("modeRandomBtn");
  const modePassphraseBtn = document.getElementById("modePassphraseBtn");
  if (modeRandomBtn && modePassphraseBtn) {
    let genMode = "random";
    const randomControls = document.getElementById("randomControls");
    const passphraseControls = document.getElementById("passphraseControls");
    const outputEl = document.getElementById("generatedOutput");
    const entropyEl = document.getElementById("genEntropyBadge");
    const strengthEl = document.getElementById("genStrengthText");
    const lenSlider = document.getElementById("genLength");
    const lenVal = document.getElementById("genLengthVal");
    const wordsSlider = document.getElementById("genWords");
    const wordsVal = document.getElementById("genWordsVal");

    if (lenSlider) lenSlider.addEventListener("input", () => { lenVal.textContent = lenSlider.value; });
    if (wordsSlider) wordsSlider.addEventListener("input", () => { wordsVal.textContent = wordsSlider.value; });

    const runGenerate = async () => {
      const body = genMode === "passphrase"
        ? {
            mode: "passphrase",
            word_count: parseInt(wordsSlider.value, 10),
            separator: document.getElementById("genSeparator").value,
            capitalize: document.getElementById("optCapitalize").checked,
            include_number: document.getElementById("optIncludeNum").checked,
          }
        : {
            mode: "random",
            length: parseInt(lenSlider.value, 10),
            use_upper: document.getElementById("optUpper").checked,
            use_lower: document.getElementById("optLower").checked,
            use_digits: document.getElementById("optDigits").checked,
            use_symbols: document.getElementById("optSymbols").checked,
            exclude_ambiguous: document.getElementById("optNoAmbiguous").checked,
          };

      const res = await fetch("/api/passwords/generate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken,
        },
        body: JSON.stringify(body),
      });
      if (res.ok) {
        const data = await res.json();
        outputEl.value = data.password;
        entropyEl.textContent = `${data.entropy_bits} bits`;
        strengthEl.textContent = data.strength;
      }
    };

    const setMode = (mode) => {
      genMode = mode;
      if (mode === "random") {
        modeRandomBtn.classList.add("active-encrypt");
        modeRandomBtn.classList.remove("bg-transparent");
        modePassphraseBtn.classList.remove("active-encrypt");
        modePassphraseBtn.classList.add("bg-transparent");
        randomControls.classList.remove("d-none");
        passphraseControls.classList.add("d-none");
      } else {
        modePassphraseBtn.classList.add("active-encrypt");
        modePassphraseBtn.classList.remove("bg-transparent");
        modeRandomBtn.classList.remove("active-encrypt");
        modeRandomBtn.classList.add("bg-transparent");
        passphraseControls.classList.remove("d-none");
        randomControls.classList.add("d-none");
      }
      runGenerate();
    };

    modeRandomBtn.addEventListener("click", () => setMode("random"));
    modePassphraseBtn.addEventListener("click", () => setMode("passphrase"));
    document.getElementById("runGeneratorBtn").addEventListener("click", runGenerate);
    document.getElementById("copyGenOutputBtn").addEventListener("click", async () => {
      if (!outputEl.value) return;
      try { await navigator.clipboard.writeText(outputEl.value); } catch (_e) {}
    });
    document.getElementById("useInVaultBtn").addEventListener("click", () => {
      const target = document.getElementById("vaultSecret");
      if (target && outputEl.value) {
        target.value = outputEl.value;
        target.focus();
      }
    });

    runGenerate();

    // Delete confirmation without inline onclick
    document.querySelectorAll(".delete-vault-form").forEach((form) => {
      form.addEventListener("submit", (e) => {
        if (!window.confirm("Delete this encrypted entry?")) {
          e.preventDefault();
        }
      });
    });

    // Vault Unlock modal
    let activeEntryId = null;
    const unlockModalEl = document.getElementById("unlockModal");
    const unlockModal = unlockModalEl ? new bootstrap.Modal(unlockModalEl) : null;
    const unlockTitle = document.getElementById("unlockEntryTitle");
    const unlockInput = document.getElementById("unlockPassphraseInput");
    const unlockError = document.getElementById("unlockErrorBox");
    const unlockResult = document.getElementById("unlockResultBox");
    const unlockedSecret = document.getElementById("unlockedSecretField");
    const unlockedNotesWrap = document.getElementById("unlockedNotesWrap");
    const unlockedNotesText = document.getElementById("unlockedNotesText");

    document.querySelectorAll(".unlock-entry-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeEntryId = btn.getAttribute("data-entry-id");
        unlockTitle.textContent = btn.getAttribute("data-entry-label");
        unlockInput.value = "";
        unlockError.classList.add("d-none");
        unlockResult.classList.add("d-none");
        if (unlockModal) unlockModal.show();
        setTimeout(() => unlockInput.focus(), 200);
      });
    });

    const confirmUnlockBtn = document.getElementById("confirmUnlockBtn");
    if (confirmUnlockBtn) {
      confirmUnlockBtn.addEventListener("click", async () => {
        if (!activeEntryId) return;
        unlockError.classList.add("d-none");
        unlockResult.classList.add("d-none");

        const res = await fetch(`/api/passwords/${activeEntryId}/unlock`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          body: JSON.stringify({ master_passphrase: unlockInput.value }),
        });
        const data = await res.json();
        if (!res.ok) {
          unlockError.textContent = data.error || "Failed to decrypt entry.";
          unlockError.classList.remove("d-none");
          return;
        }
        unlockedSecret.value = data.secret;
        if (data.notes) {
          unlockedNotesText.textContent = data.notes;
          unlockedNotesWrap.classList.remove("d-none");
        } else {
          unlockedNotesWrap.classList.add("d-none");
        }
        unlockResult.classList.remove("d-none");
      });
    }

    const copyUnlockedBtn = document.getElementById("copyUnlockedBtn");
    if (copyUnlockedBtn) {
      copyUnlockedBtn.addEventListener("click", async () => {
        if (!unlockedSecret.value) return;
        try { await navigator.clipboard.writeText(unlockedSecret.value); } catch (_e) {}
      });
    }
  }
});
