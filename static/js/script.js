/**
 * Client-side interactions for CipherVault:
 * - Light / Dark theme toggle persisted via /api/theme (with CSRF header)
 * - Mobile sidebar drawer toggle
 * - Drag-and-drop file upload zone with file size preview
 * - Password visibility toggle & playful weak-password roasts (Easter Egg #3)
 * - Strong password generator & Zero-Knowledge Password Vault (/passwords)
 * - Ctrl+K Command Palette (Easter Egg #4)
 * - 5x Shield Logo Click -> Crypto Keyspace Inspector (Easter Egg #2)
 * - Konami Code or typing "matrix" -> AES-256 Cipher Rain Canvas (Easter Egg #1)
 */

document.addEventListener("DOMContentLoaded", () => {
  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.getAttribute("content") : "";

  // ------------------------------------------------------------------
  // 1. Light / Dark Theme Toggle
  // ------------------------------------------------------------------
  const themeBtn = document.getElementById("themeToggleBtn");
  function updateThemeVisual(theme) {
    const icon = document.getElementById("themeIcon");
    const label = document.getElementById("themeLabel");
    if (icon) icon.textContent = theme === "Dark" ? "☀" : "☾";
    if (label) label.textContent = theme === "Dark" ? "Light" : "Dark";
    if (themeBtn) {
      themeBtn.setAttribute(
        "title",
        theme === "Dark" ? "Switch to Light mode" : "Switch to Dark mode"
      );
    }
  }

  async function toggleTheme() {
    const root = document.documentElement;
    const current = root.getAttribute("data-theme") || "Dark";
    const next = current === "Dark" ? "Light" : "Dark";
    root.setAttribute("data-theme", next);
    updateThemeVisual(next);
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
      // Non-fatal fallback
    }
  }

  if (themeBtn) {
    themeBtn.addEventListener("click", toggleTheme);
    updateThemeVisual(document.documentElement.getAttribute("data-theme") || "Dark");
  }

  // ------------------------------------------------------------------
  // 2. Mobile Sidebar Drawer
  // ------------------------------------------------------------------
  const mobileMenuBtn = document.getElementById("mobileMenuBtn");
  const sidebarEl = document.getElementById("vaultSidebar");
  const sidebarBackdrop = document.getElementById("sidebarBackdrop");
  if (mobileMenuBtn && sidebarEl && sidebarBackdrop) {
    const closeDrawer = () => {
      sidebarEl.classList.remove("open");
      sidebarBackdrop.classList.remove("show");
    };
    mobileMenuBtn.addEventListener("click", () => {
      sidebarEl.classList.toggle("open");
      sidebarBackdrop.classList.toggle("show");
    });
    sidebarBackdrop.addEventListener("click", closeDrawer);
  }

  // ------------------------------------------------------------------
  // 3. Drag-and-Drop File Selection
  // ------------------------------------------------------------------
  const dropzone = document.getElementById("fileDropzone");
  const fileInput = document.getElementById("fileInput");
  const previewBox = document.getElementById("filePreview");
  const previewName = document.getElementById("filePreviewName");
  const previewMeta = document.getElementById("filePreviewMeta");
  const clearFileBtn = document.getElementById("clearFileBtn");
  const fileRequiredError = document.getElementById("fileRequiredError");

  function clearFileError() {
    if (fileRequiredError) fileRequiredError.classList.add("d-none");
    if (dropzone) dropzone.classList.remove("dropzone-error");
  }

  function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB"];
    const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const val = bytes / Math.pow(1024, idx);
    return idx === 0 ? `${bytes} B` : `${val.toFixed(2)} ${units[idx]}`;
  }

  function renderSelectedFile(file) {
    if (!previewBox || !file) return;
    clearFileError();
    previewName.textContent = file.name;
    previewMeta.textContent = `${formatBytes(file.size)} · ${file.type || "Binary / Document"}`;
    previewBox.classList.remove("d-none");
    if (dropzone) dropzone.classList.add("d-none");
  }

  if (dropzone && fileInput) {
    const parentForm = fileInput.closest("form");
    if (parentForm) {
      parentForm.addEventListener("submit", (e) => {
        if (!fileInput.files || fileInput.files.length === 0) {
          e.preventDefault();
          if (fileRequiredError) fileRequiredError.classList.remove("d-none");
          dropzone.classList.add("dropzone-error");
          dropzone.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      });
    }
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

  // ------------------------------------------------------------------
  // 4. Password Visibility Toggles & Encryptor Generator + Easter Egg #3
  // ------------------------------------------------------------------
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

  const genBtn = document.getElementById("generatePasswordBtn");
  const pwdInput = document.getElementById("passwordInput");
  const confirmPwdInput = document.getElementById("confirmPasswordInput");
  const copyBtn = document.getElementById("copyPasswordBtn");
  const strengthBar = document.getElementById("strengthBar");
  const strengthLabel = document.getElementById("strengthLabel");

  function updatePasswordStrength(val) {
    if (!strengthBar || !strengthLabel) return;
    const lowerVal = val.trim().toLowerCase();

    // Easter Egg #3: Playful cybersecurity roasts for infamous weak passwords
    if (lowerVal === "hunter2") {
      strengthBar.style.width = "18%";
      strengthBar.style.backgroundColor = "#f59e0b";
      strengthLabel.textContent = "All I see is ******* — classic IRC reference, still terrible for AES-256!";
      return;
    }
    if (["password", "password123", "123456", "12345678", "admin", "qwerty"].includes(lowerVal)) {
      strengthBar.style.width = "10%";
      strengthBar.style.backgroundColor = "#f43f5e";
      strengthLabel.textContent = "Seriously? A toaster could crack that in 0.0002s. Click 'Generate strong password'!";
      return;
    }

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
          if (confirmPwdInput) confirmPwdInput.value = data.password;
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
        setTimeout(() => { copyBtn.textContent = orig; }, 1500);
      } catch (_err) {}
    });
  }

  // ------------------------------------------------------------------
  // 5. Password Generator & Zero-Knowledge Vault (/passwords)
  // ------------------------------------------------------------------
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

    document.querySelectorAll(".delete-vault-form").forEach((form) => {
      form.addEventListener("submit", (e) => {
        if (!window.confirm("Delete this encrypted entry?")) {
          e.preventDefault();
        }
      });
    });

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

  // ------------------------------------------------------------------
  // 6. Easter Egg #1: AES-256 Cipher Rain (Konami Code or "matrix")
  // ------------------------------------------------------------------
  const rainOverlay = document.getElementById("cipherRainOverlay");
  const rainCanvas = document.getElementById("cipherRainCanvas");
  let rainAnimId = null;
  let rainTimeoutId = null;

  function stopCipherRain() {
    if (!rainOverlay) return;
    rainOverlay.classList.remove("active");
    if (rainAnimId) {
      cancelAnimationFrame(rainAnimId);
      rainAnimId = null;
    }
    if (rainTimeoutId) {
      clearTimeout(rainTimeoutId);
      rainTimeoutId = null;
    }
  }

  function startCipherRain() {
    if (!rainOverlay || !rainCanvas) return;
    rainOverlay.classList.add("active");
    const ctx = rainCanvas.getContext("2d");
    rainCanvas.width = window.innerWidth;
    rainCanvas.height = window.innerHeight;

    const glyphs = "0123456789ABCDEFAES256GCM".split("");
    const fontSize = 15;
    const columns = Math.floor(rainCanvas.width / fontSize);
    const drops = Array(columns).fill(1);

    const draw = () => {
      ctx.fillStyle = "rgba(10, 14, 15, 0.14)";
      ctx.fillRect(0, 0, rainCanvas.width, rainCanvas.height);
      ctx.fillStyle = "#00d4aa";
      ctx.font = `${fontSize}px 'JetBrains Mono', monospace`;
      for (let i = 0; i < drops.length; i++) {
        const ch = glyphs[Math.floor(Math.random() * glyphs.length)];
        ctx.fillText(ch, i * fontSize, drops[i] * fontSize);
        if (drops[i] * fontSize > rainCanvas.height && Math.random() > 0.975) {
          drops[i] = 0;
        }
        drops[i]++;
      }
      rainAnimId = requestAnimationFrame(draw);
    };
    draw();
    rainTimeoutId = setTimeout(stopCipherRain, 7000);
  }

  if (rainOverlay) {
    rainOverlay.addEventListener("click", stopCipherRain);
  }

  // ------------------------------------------------------------------
  // 7. Easter Egg #2: 5x Shield Logo Click -> Crypto Keyspace Inspector
  // ------------------------------------------------------------------
  const inspectorModalEl = document.getElementById("cryptoInspectorModal");
  const inspectorModal = inspectorModalEl ? new bootstrap.Modal(inspectorModalEl) : null;
  const brandLogo = document.getElementById("brandLogoSecret");
  let logoClicks = 0;
  let logoTimer = null;

  if (brandLogo && inspectorModal) {
    brandLogo.addEventListener("click", (e) => {
      logoClicks++;
      if (logoTimer) clearTimeout(logoTimer);
      if (logoClicks >= 5) {
        e.preventDefault();
        logoClicks = 0;
        inspectorModal.show();
      } else {
        logoTimer = setTimeout(() => { logoClicks = 0; }, 1400);
      }
    });
  }

  // ------------------------------------------------------------------
  // 8. Easter Egg #4: Ctrl+K Command Palette
  // ------------------------------------------------------------------
  const cmdModalEl = document.getElementById("cmdPaletteModal");
  const cmdModal = cmdModalEl ? new bootstrap.Modal(cmdModalEl) : null;
  const cmdTrigger = document.getElementById("cmdPaletteTrigger");
  const cmdSearch = document.getElementById("cmdSearchInput");
  const cmdItems = document.querySelectorAll(".cmd-list-item");

  function openCmdPalette() {
    if (!cmdModal) return;
    if (cmdSearch) cmdSearch.value = "";
    cmdItems.forEach((el) => el.classList.remove("d-none"));
    cmdModal.show();
    setTimeout(() => { if (cmdSearch) cmdSearch.focus(); }, 180);
  }

  if (cmdTrigger) {
    cmdTrigger.addEventListener("click", openCmdPalette);
  }

  if (cmdSearch) {
    cmdSearch.addEventListener("input", () => {
      const q = cmdSearch.value.trim().toLowerCase();
      cmdItems.forEach((el) => {
        const text = el.textContent.toLowerCase();
        el.classList.toggle("d-none", q.length > 0 && !text.includes(q));
      });
    });
  }

  cmdItems.forEach((btn) => {
    btn.addEventListener("click", () => {
      const href = btn.getAttribute("data-cmd-href");
      const action = btn.getAttribute("data-cmd-action");
      if (cmdModal) cmdModal.hide();
      if (href) {
        window.location.href = href;
      } else if (action === "toggle-theme") {
        toggleTheme();
      } else if (action === "cipher-rain") {
        startCipherRain();
      } else if (action === "crypto-inspector" && inspectorModal) {
        inspectorModal.show();
      }
    });
  });

  // Global keyboard shortcuts: Ctrl+K, Esc, Konami Code, and typing "matrix"
  const konami = [
    "ArrowUp", "ArrowUp", "ArrowDown", "ArrowDown",
    "ArrowLeft", "ArrowRight", "ArrowLeft", "ArrowRight", "b", "a",
  ];
  let konamiPos = 0;
  let typedBuffer = "";

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdPalette();
      return;
    }
    if (e.key === "Escape") {
      stopCipherRain();
      return;
    }

    // Skip sequence listeners when typing inside an input/textarea
    const tag = (e.target && e.target.tagName) ? e.target.tagName.toLowerCase() : "";
    if (tag === "input" || tag === "textarea" || tag === "select") return;

    if (e.key === konami[konamiPos] || e.key.toLowerCase() === konami[konamiPos]) {
      konamiPos++;
      if (konamiPos === konami.length) {
        konamiPos = 0;
        startCipherRain();
      }
    } else {
      konamiPos = 0;
    }

    if (e.key.length === 1) {
      typedBuffer = (typedBuffer + e.key.toLowerCase()).slice(-6);
      if (typedBuffer === "matrix") {
        typedBuffer = "";
        startCipherRain();
      }
    }
  });

  // ------------------------------------------------------------------
  // 9. Creative Branded CipherQR Modal Controller (Shared across pages)
  // ------------------------------------------------------------------
  const qrModalEl = document.getElementById("cipherQrModal");
  const qrModal = qrModalEl ? new bootstrap.Modal(qrModalEl) : null;
  const qrImg = document.getElementById("cipherQrPreviewImg");
  const qrErr = document.getElementById("cipherQrError");
  const qrDl = document.getElementById("cipherQrDownloadLink");
  const qrStyleBadge = document.getElementById("cipherQrStyleBadge");
  const qrStyleBtns = document.querySelectorAll(".qr-style-btn");
  let activeQrPayload = "";
  let activeQrCaption = "CIPHERVAULT · SCAN TO TRANSFER KEY";
  let activeQrStyle = "remix";

  async function renderCipherQr(style) {
    if (!activeQrPayload || !qrImg) return;
    activeQrStyle = style || activeQrStyle;
    qrStyleBtns.forEach((b) => {
      const match = b.getAttribute("data-qr-style") === activeQrStyle;
      b.classList.toggle("btn-vault-primary", match);
      b.classList.toggle("btn-vault-ghost", !match);
    });
    if (qrErr) qrErr.classList.add("d-none");

    const res = await fetch("/api/qr/render", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
      },
      body: JSON.stringify({
        data: activeQrPayload,
        style: activeQrStyle,
        caption: activeQrCaption,
      }),
    });
    const out = await res.json();
    if (!res.ok) {
      if (qrErr) {
        qrErr.textContent = out.error || "Could not render CipherQR.";
        qrErr.classList.remove("d-none");
      }
      return;
    }
    qrImg.src = out.data_uri;
    if (qrStyleBadge && out.style_name) {
      qrStyleBadge.textContent = out.style_name;
    }
    if (qrDl) {
      qrDl.href = out.data_uri;
      qrDl.download = `ciphervault-${activeQrStyle}-qr.png`;
    }
  }

  function openCipherQr(data, caption) {
    if (!data || !qrModal) return;
    activeQrPayload = data;
    activeQrCaption = caption || "CIPHERVAULT · SCAN TO TRANSFER KEY";
    qrModal.show();
    renderCipherQr("remix");
  }

  qrStyleBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      renderCipherQr(btn.getAttribute("data-qr-style"));
    });
  });

  const openGenQrBtn = document.getElementById("openGenQrBtn");
  if (openGenQrBtn) {
    openGenQrBtn.addEventListener("click", () => {
      const out = document.getElementById("generatedOutput");
      if (out && out.value) openCipherQr(out.value, "CIPHERVAULT · GENERATED KEY");
    });
  }

  const unlockQrBtn = document.getElementById("unlockQrBtn");
  if (unlockQrBtn) {
    unlockQrBtn.addEventListener("click", () => {
      const sec = document.getElementById("unlockedSecretField");
      if (sec && sec.value) {
        const unlockModalEl = document.getElementById("unlockModal");
        if (unlockModalEl) {
          const inst = bootstrap.Modal.getInstance(unlockModalEl);
          if (inst) inst.hide();
        }
        setTimeout(() => openCipherQr(sec.value, "CIPHERVAULT · VAULT SECRET"), 180);
      }
    });
  }

  const encryptQrBtn = document.getElementById("encryptQrBtn");
  if (encryptQrBtn && pwdInput) {
    encryptQrBtn.addEventListener("click", () => {
      if (pwdInput.value) {
        openCipherQr(pwdInput.value, "CIPHERVAULT · FILE ENCRYPTION KEY");
      } else {
        pwdInput.focus();
      }
    });
  }

  // ------------------------------------------------------------------
  // 10. RSA-2048 Keypair Studio (/rsa)
  // ------------------------------------------------------------------
  const genRsaBtn = document.getElementById("generateRsaKeysBtn");
  const rsaResultBox = document.getElementById("rsaKeyResult");
  const genPubPem = document.getElementById("genPublicPem");
  const genPrivPem = document.getElementById("genPrivatePem");
  const rsaFpEl = document.getElementById("rsaFingerprint");

  function downloadTextFile(filename, content) {
    const blob = new Blob([content], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  if (genRsaBtn) {
    genRsaBtn.addEventListener("click", async () => {
      genRsaBtn.disabled = true;
      const origText = genRsaBtn.textContent;
      genRsaBtn.textContent = "Generating 2048-bit RSA…";
      try {
        const passInput = document.getElementById("rsaKeyPassphrase");
        const res = await fetch("/api/rsa/generate-keys", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-CSRF-Token": csrfToken,
          },
          body: JSON.stringify({ passphrase: passInput ? passInput.value : "" }),
        });
        if (res.ok) {
          const data = await res.json();
          if (genPubPem) genPubPem.value = data.public_pem;
          if (genPrivPem) genPrivPem.value = data.private_pem;
          if (rsaFpEl) rsaFpEl.textContent = data.fingerprint;
          if (rsaResultBox) rsaResultBox.classList.remove("d-none");
        }
      } finally {
        genRsaBtn.disabled = false;
        genRsaBtn.textContent = origText;
      }
    });
  }

  const copyPubBtn = document.getElementById("copyPubPemBtn");
  if (copyPubBtn && genPubPem) {
    copyPubBtn.addEventListener("click", async () => {
      if (!genPubPem.value) return;
      try {
        await navigator.clipboard.writeText(genPubPem.value);
        const orig = copyPubBtn.textContent;
        copyPubBtn.textContent = "Copied";
        setTimeout(() => { copyPubBtn.textContent = orig; }, 1500);
      } catch (_e) {}
    });
  }

  const copyPrivBtn = document.getElementById("copyPrivPemBtn");
  if (copyPrivBtn && genPrivPem) {
    copyPrivBtn.addEventListener("click", async () => {
      if (!genPrivPem.value) return;
      try {
        await navigator.clipboard.writeText(genPrivPem.value);
        const orig = copyPrivBtn.textContent;
        copyPrivBtn.textContent = "Copied";
        setTimeout(() => { copyPrivBtn.textContent = orig; }, 1500);
      } catch (_e) {}
    });
  }

  const dlPubBtn = document.getElementById("downloadPubPemBtn");
  if (dlPubBtn && genPubPem) {
    dlPubBtn.addEventListener("click", () => {
      if (genPubPem.value) downloadTextFile("ciphervault_public.pem", genPubPem.value);
    });
  }

  const dlPrivBtn = document.getElementById("downloadPrivPemBtn");
  if (dlPrivBtn && genPrivPem) {
    dlPrivBtn.addEventListener("click", () => {
      if (genPrivPem.value) downloadTextFile("ciphervault_private.pem", genPrivPem.value);
    });
  }

  const useRsaDemoBtn = document.getElementById("useRsaKeysDemoBtn");
  if (useRsaDemoBtn && genPubPem && genPrivPem) {
    useRsaDemoBtn.addEventListener("click", () => {
      const encPub = document.getElementById("rsaEncPublicPem");
      const decPriv = document.getElementById("rsaDecPrivatePem");
      const keyPass = document.getElementById("rsaKeyPassphrase");
      const decPass = document.getElementById("rsaDecPassphrase");
      if (encPub) encPub.value = genPubPem.value;
      if (decPriv) decPriv.value = genPrivPem.value;
      if (keyPass && decPass && keyPass.value) decPass.value = keyPass.value;
    });
  }

  const rsaPubQrBtn = document.getElementById("rsaPubQrBtn");
  if (rsaPubQrBtn && genPubPem) {
    rsaPubQrBtn.addEventListener("click", () => {
      if (genPubPem.value) {
        openCipherQr(genPubPem.value, "CIPHERVAULT · RSA-2048 PUBLIC KEY");
      }
    });
  }
});
