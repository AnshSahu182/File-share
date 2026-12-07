(() => {
  "use strict";

  // Public MQTT-over-WebSocket brokers for serverless signaling (0 file bytes pass here)
  const MQTT_BROKERS = [
    "wss://broker.emqx.io:8084/mqtt",
    "wss://broker.hivemq.com:8884/mqtt",
  ];
  const TOPIC_PREFIX = "zerovault-drop/v1";
  const ICE_SERVERS = [
    { urls: "stun:stun.l.google.com:19302" },
    { urls: "stun:stun1.l.google.com:19302" },
    { urls: "stun:stun.cloudflare.com:3478" },
  ];

  const MAX_PIN_ATTEMPTS = 3;
  const CHUNK_SIZE = 16384; // 16 KB safe across all WebRTC browsers
  const MAX_BUFFERED_AMOUNT = 262144; // 256 KB backpressure threshold
  const DESTROYED_STORAGE_KEY = "zerovault_destroyed_rooms";

  // DOM helpers
  const $ = (id) => document.getElementById(id);
  const show = (el) => el.classList.remove("hidden");
  const hide = (el) => el.classList.add("hidden");

  let toastTimer = null;
  function toast(msg) {
    const el = $("toast");
    el.textContent = msg;
    show(el);
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => hide(el), 2800);
  }

  function formatBytes(bytes) {
    if (bytes === 0) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const i = Math.floor(Math.log(bytes) / Math.log(1024));
    return `${(bytes / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function randomHex(byteLen) {
    const buf = new Uint8Array(byteLen);
    crypto.getRandomValues(buf);
    return Array.from(buf, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function generateSixDigitPin() {
    const buf = new Uint32Array(1);
    crypto.getRandomValues(buf);
    return String(buf[0] % 1000000).padStart(6, "0");
  }

  // Pure-JS SHA-256 so challenge-response hashing works on https://, http://, and file://
  function sha256Hex(ascii) {
    const rightRotate = (value, amount) => (value >>> amount) | (value << (32 - amount));
    const maxWord = Math.pow(2, 32);
    const words = [];
    const asciiBitLength = ascii.length * 8;
    let hash = (sha256Hex.h = sha256Hex.h || []);
    let k = (sha256Hex.k = sha256Hex.k || []);
    let primeCounter = k.length;
    const isComposite = {};

    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }

    ascii += "\x80";
    while ((ascii.length % 64) - 56) ascii += "\x00";
    for (let i = 0; i < ascii.length; i++) {
      const j = ascii.charCodeAt(i);
      words[i >> 2] |= j << (((3 - i) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;

    const h = hash.slice(0, 8);
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = h.slice(0);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15];
        const w2 = w[i - 2];
        const a = h[0];
        const e = h[4];
        const temp1 =
          h[7] +
          (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
          ((e & h[5]) ^ (~e & h[6])) +
          k[i] +
          (w[i] =
            i < 16
              ? w[i]
              : (w[i - 16] +
                  (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                  w[i - 7] +
                  (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) |
                0);
        const temp2 =
          (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
          ((a & h[1]) ^ (a & h[2]) ^ (h[1] & h[2]));
        h.unshift((temp1 + temp2) | 0);
        h.pop();
      }
      for (let i = 0; i < 8; i++) h[i] = (h[i] + oldHash[i]) | 0;
    }

    let result = "";
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j >= 0; j--) {
        const b = (h[i] >> (j * 8)) & 255;
        result += (b < 16 ? "0" : "") + b.toString(16);
      }
    }
    return result;
  }

  function getDestroyedRooms() {
    try {
      return new Set(JSON.parse(localStorage.getItem(DESTROYED_STORAGE_KEY) || "[]"));
    } catch {
      return new Set();
    }
  }

  function markRoomDestroyedLocally(roomId) {
    try {
      const set = getDestroyedRooms();
      set.add(roomId);
      const arr = Array.from(set).slice(-50);
      localStorage.setItem(DESTROYED_STORAGE_KEY, JSON.stringify(arr));
    } catch {
      // Ignore storage quota issues
    }
  }

  function isRoomDestroyedLocally(roomId) {
    return getDestroyedRooms().has(roomId);
  }

  // Global network status indicator
  function updateNetworkIndicator(customLabel) {
    const dot = $("net-dot");
    const pill = $("global-status");
    if (!navigator.onLine) {
      dot.className = "brand-dot offline";
      pill.textContent = "Offline — Internet required";
      return;
    }
    dot.className = "brand-dot online";
    pill.textContent = customLabel || "Online";
  }

  window.addEventListener("online", () => updateNetworkIndicator("Online"));
  window.addEventListener("offline", () => updateNetworkIndicator("Offline — Internet required"));

  // Connect to first working MQTT-over-WSS broker
  function connectMqtt(brokerIndex = 0) {
    return new Promise((resolve, reject) => {
      if (typeof window.mqtt === "undefined") {
        reject(new Error("Signaling library failed to load. Check internet connection."));
        return;
      }
      const url = MQTT_BROKERS[brokerIndex];
      if (!url) {
        reject(new Error("Could not reach signaling brokers."));
        return;
      }

      let settled = false;
      const client = window.mqtt.connect(url, {
        clientId: `zv_${randomHex(6)}`,
        clean: true,
        connectTimeout: 7000,
        reconnectPeriod: 2500,
      });

      const timer = setTimeout(() => {
        if (!settled) {
          settled = true;
          client.end(true);
          connectMqtt(brokerIndex + 1).then(resolve, reject);
        }
      }, 7500);

      client.on("connect", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          resolve(client);
        }
      });

      client.on("error", () => {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          client.end(true);
          connectMqtt(brokerIndex + 1).then(resolve, reject);
        }
      });
    });
  }

  async function copyText(text, successMsg) {
    try {
      await navigator.clipboard.writeText(text);
      toast(successMsg);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(successMsg);
    }
  }

  function showView(viewName) {
    const views = {
      home: $("home-view"),
      "receive-join": $("receive-join-view"),
      sender: $("sender-view"),
      receiver: $("receiver-view"),
    };
    Object.entries(views).forEach(([key, el]) => {
      if (key === viewName) show(el);
      else hide(el);
    });

    if (viewName === "home") {
      hide($("nav-send-btn"));
      hide($("nav-recv-btn"));
    } else if (viewName === "receiver") {
      hide($("nav-send-btn"));
      hide($("nav-recv-btn"));
    } else {
      show($("nav-send-btn"));
      show($("nav-recv-btn"));
    }
  }

  function parseRoomInput(raw) {
    const text = (raw || "").trim();
    if (!text) return null;
    if (/^[a-f0-9]{8,32}$/i.test(text)) {
      return text;
    }
    try {
      const parsed = new URL(text);
      const id = parsed.searchParams.get("room");
      if (id && /^[a-f0-9]{8,32}$/i.test(id)) {
        return id;
      }
    } catch {}
    const match = text.match(/[?&]room=([a-f0-9]{8,32})/i);
    return match ? match[1] : null;
  }

  // =========================================================================
  // SENDER FLOW
  // =========================================================================
  let senderInitialized = false;
  let senderHasActiveShare = false;
  let resetSenderFn = null;

  function initSender() {
    showView("sender");
    updateNetworkIndicator("Ready to share");

    if (senderInitialized) {
      if (!senderHasActiveShare && resetSenderFn) {
        resetSenderFn();
      }
      return;
    }
    senderInitialized = true;

    const fileInput = $("file-input");
    const dropzone = $("dropzone");
    const selectedWrap = $("selected-files-wrap");
    const filesList = $("selected-files-list");

    let selectedFiles = [];
    let roomId = null;
    let senderPin = null;
    let mqttClient = null;
    let peerConn = null;
    let dataChannel = null;
    let wrongAttempts = 0;
    let verifiedClientId = null;
    let isDestroyed = false;
    let transferInProgress = false;
    const pendingChallenges = new Map(); // clientId -> nonce

    resetSenderFn = () => {
      selectedFiles = [];
      roomId = null;
      senderPin = null;
      wrongAttempts = 0;
      verifiedClientId = null;
      isDestroyed = false;
      transferInProgress = false;
      senderHasActiveShare = false;
      pendingChallenges.clear();
      renderSelectedFiles();
      show($("sender-pick-section"));
      hide($("sender-share-section"));
      hide($("sender-destroyed-section"));
      hide($("sender-progress-wrap"));
      show($("btn-back-from-sender"));
    };

    function renderSelectedFiles() {
      filesList.innerHTML = "";
      if (selectedFiles.length === 0) {
        hide(selectedWrap);
        return;
      }
      let total = 0;
      selectedFiles.forEach((file) => {
        total += file.size;
        const li = document.createElement("li");
        li.className = "file-item";
        li.innerHTML = `
          <span class="file-name"></span>
          <span class="file-meta">${formatBytes(file.size)}</span>
        `;
        li.querySelector(".file-name").textContent = file.name;
        filesList.appendChild(li);
      });
      $("file-count").textContent = String(selectedFiles.length);
      $("file-total-size").textContent = formatBytes(total);
      show(selectedWrap);
    }

    function addFiles(fileList) {
      const incoming = Array.from(fileList || []);
      if (incoming.length === 0) return;
      selectedFiles = selectedFiles.concat(incoming);
      renderSelectedFiles();
    }

    fileInput.addEventListener("change", (e) => {
      addFiles(e.target.files);
      fileInput.value = "";
    });

    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });

    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));

    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      addFiles(e.dataTransfer.files);
    });

    $("btn-clear-files").addEventListener("click", () => {
      selectedFiles = [];
      renderSelectedFiles();
    });

    function buildShareUrl(id) {
      const url = new URL(window.location.href);
      url.search = `?room=${encodeURIComponent(id)}`;
      url.hash = "";
      return url.toString();
    }

    function renderQr(url) {
      const container = $("qr-container");
      container.innerHTML = "";
      if (typeof window.QRCode === "undefined") {
        container.textContent = "QR library unavailable";
        return;
      }
      new window.QRCode(container, {
        text: url,
        width: 172,
        height: 172,
        colorDark: "#0f172a",
        colorLight: "#ffffff",
        correctLevel: window.QRCode.CorrectLevel.M,
      });
    }

    function getQrPngBlob() {
      return new Promise((resolve, reject) => {
        const container = $("qr-container");
        const canvas = container.querySelector("canvas");
        const img = container.querySelector("img");
        const pad = 16;

        const drawToOffscreen = (source, w, h) => {
          const out = document.createElement("canvas");
          out.width = w + pad * 2;
          out.height = h + pad * 2;
          const ctx = out.getContext("2d");
          ctx.fillStyle = "#ffffff";
          ctx.fillRect(0, 0, out.width, out.height);
          ctx.drawImage(source, pad, pad, w, h);
          out.toBlob((blob) => {
            if (blob) resolve(blob);
            else reject(new Error("Could not encode QR image"));
          }, "image/png");
        };

        if (canvas) {
          drawToOffscreen(canvas, canvas.width, canvas.height);
        } else if (img && img.complete) {
          drawToOffscreen(img, img.naturalWidth || 172, img.naturalHeight || 172);
        } else {
          reject(new Error("QR code not ready yet"));
        }
      });
    }

    $("btn-copy-pin").addEventListener("click", () => {
      if (senderPin) copyText(senderPin, "6-digit PIN copied!");
    });

    $("btn-copy-link").addEventListener("click", () => {
      copyText($("share-link-input").value, "Share link copied!");
    });

    $("btn-copy-qr").addEventListener("click", async () => {
      try {
        const blob = await getQrPngBlob();
        if (navigator.clipboard && window.ClipboardItem) {
          await navigator.clipboard.write([new window.ClipboardItem({ "image/png": blob })]);
          toast("QR code image copied to clipboard!");
          return;
        }
        throw new Error("Clipboard image API unsupported");
      } catch {
        toast("Your browser blocked copying images — use 'Save QR' instead.");
      }
    });

    $("btn-download-qr").addEventListener("click", async () => {
      try {
        const blob = await getQrPngBlob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `zerovault-qr-${roomId.slice(0, 6)}.png`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      } catch (err) {
        toast(err.message);
      }
    });

    function publishToReceiver(clientId, payload) {
      if (!mqttClient || !mqttClient.connected) return;
      mqttClient.publish(`${TOPIC_PREFIX}/${roomId}/to-recv/${clientId}`, JSON.stringify(payload));
    }

    function cleanupConnections() {
      try {
        if (dataChannel) dataChannel.close();
      } catch {}
      try {
        if (peerConn) peerConn.close();
      } catch {}
      dataChannel = null;
      peerConn = null;
    }

    function destroyRoom(reasonMsg, isSuccess = false) {
      if (isDestroyed) return;
      isDestroyed = true;
      transferInProgress = false;
      senderHasActiveShare = false;
      show($("btn-back-from-sender"));

      if (roomId) {
        markRoomDestroyedLocally(roomId);
      }

      if (mqttClient && mqttClient.connected && roomId) {
        // Retain destroyed flag briefly on status topic so late visitors know it's gone
        mqttClient.publish(
          `${TOPIC_PREFIX}/${roomId}/status`,
          JSON.stringify({ destroyed: true, reason: isSuccess ? "completed" : "revoked" }),
          { retain: true }
        );
        if (verifiedClientId) {
          publishToReceiver(verifiedClientId, {
            type: "destroyed",
            reason: isSuccess ? "completed" : "revoked",
          });
        }
        setTimeout(() => {
          try {
            mqttClient.end(true);
          } catch {}
          mqttClient = null;
        }, 400);
      }

      cleanupConnections();
      senderPin = null;
      selectedFiles = [];
      pendingChallenges.clear();

      $("qr-container").innerHTML = "";
      $("share-link-input").value = "";
      $("sender-pin").textContent = "------";

      hide($("sender-share-section"));
      hide($("sender-pick-section"));
      $("sender-destroyed-icon").textContent = isSuccess ? "✅" : "🔥";
      $("sender-destroyed-title").textContent = isSuccess
        ? "Transfer Complete — Link & QR Destroyed"
        : "Link, QR & PIN Destroyed";
      $("sender-destroyed-msg").textContent = reasonMsg;
      show($("sender-destroyed-section"));
      updateNetworkIndicator(isSuccess ? "Transfer complete" : "Link destroyed");
    }

    $("btn-destroy-now").addEventListener("click", () => {
      destroyRoom("You cancelled this share. The link, QR code, and PIN are permanently unusable.");
    });

    $("btn-sender-reset").addEventListener("click", () => {
      if (resetSenderFn) resetSenderFn();
      updateNetworkIndicator("Ready to share");
    });

    async function streamAllFilesOverChannel(dc) {
      transferInProgress = true;
      show($("sender-progress-wrap"));
      $("sender-state").textContent = "Transferring files...";

      const totalBytes = selectedFiles.reduce((acc, f) => acc + f.size, 0);
      let sentBytes = 0;

      dc.bufferedAmountLowThreshold = 65536;

      const waitForBufferLow = () =>
        new Promise((resolve) => {
          if (dc.bufferedAmount <= MAX_BUFFERED_AMOUNT || dc.readyState !== "open") {
            resolve();
            return;
          }
          const onLow = () => {
            dc.removeEventListener("bufferedamountlow", onLow);
            resolve();
          };
          dc.addEventListener("bufferedamountlow", onLow);
        });

      const manifest = selectedFiles.map((f, index) => ({
        index,
        name: f.name,
        size: f.size,
        mime: f.type || "application/octet-stream",
      }));

      dc.send(JSON.stringify({ type: "manifest", files: manifest, totalBytes }));

      for (let i = 0; i < selectedFiles.length; i++) {
        const file = selectedFiles[i];
        dc.send(
          JSON.stringify({
            type: "file-start",
            index: i,
            name: file.name,
            size: file.size,
            mime: file.type || "application/octet-stream",
          })
        );

        let offset = 0;
        while (offset < file.size) {
          if (isDestroyed || dc.readyState !== "open") {
            throw new Error("Connection closed during transfer");
          }
          if (dc.bufferedAmount > MAX_BUFFERED_AMOUNT) {
            await waitForBufferLow();
          }
          const slice = file.slice(offset, offset + CHUNK_SIZE);
          const buf = await slice.arrayBuffer();
          dc.send(buf);
          offset += buf.byteLength;
          sentBytes += buf.byteLength;

          const pct = totalBytes === 0 ? 100 : Math.min(100, Math.round((sentBytes / totalBytes) * 100));
          $("sender-progress-label").textContent = `Sending (${i + 1}/${selectedFiles.length}): ${file.name}`;
          $("sender-progress-pct").textContent = `${pct}%`;
          $("sender-progress-bar").style.width = `${pct}%`;
        }

        dc.send(JSON.stringify({ type: "file-end", index: i }));
      }

      $("sender-progress-label").textContent = "Finalizing with receiver...";
      $("sender-progress-pct").textContent = "100%";
      $("sender-progress-bar").style.width = "100%";
    }

    async function startSenderWebRTC(clientId) {
      $("sender-state").textContent = "PIN verified! Connecting P2P...";
      peerConn = new RTCPeerConnection({ iceServers: ICE_SERVERS });

      peerConn.onicecandidate = (event) => {
        if (event.candidate && !isDestroyed) {
          publishToReceiver(clientId, {
            type: "webrtc-ice",
            candidate: event.candidate,
          });
        }
      };

      peerConn.oniceconnectionstatechange = () => {
        if (!peerConn || isDestroyed) return;
        const st = peerConn.iceConnectionState;
        if (st === "connected" || st === "completed") {
          $("sender-state").textContent = "Connected directly (P2P)";
        } else if (st === "failed" || st === "disconnected") {
          if (transferInProgress) {
            $("sender-state").textContent = "Connection interrupted! Both must stay online.";
          }
        }
      };

      dataChannel = peerConn.createDataChannel("zerovault", { ordered: true });
      dataChannel.binaryType = "arraybuffer";

      dataChannel.onopen = () => {
        streamAllFilesOverChannel(dataChannel).catch((err) => {
          if (!isDestroyed) {
            $("sender-state").textContent = err.message;
          }
        });
      };

      dataChannel.onmessage = (event) => {
        if (typeof event.data !== "string") return;
        try {
          const msg = JSON.parse(event.data);
          if (msg.type === "transfer-complete-ack") {
            destroyRoom(
              "All files were transferred successfully. The link, QR code, and 6-digit PIN have been permanently destroyed.",
              true
            );
          }
        } catch {}
      };

      const offer = await peerConn.createOffer();
      await peerConn.setLocalDescription(offer);
      publishToReceiver(clientId, {
        type: "webrtc-offer",
        sdp: peerConn.localDescription,
      });
    }

    $("btn-create-share").addEventListener("click", async () => {
      if (selectedFiles.length === 0) {
        toast("Please select at least one file first.");
        return;
      }
      if (!navigator.onLine) {
        toast("You are offline. Connect to the internet first.");
        return;
      }

      const btn = $("btn-create-share");
      btn.disabled = true;
      btn.textContent = "Connecting...";

      try {
        roomId = randomHex(8);
        senderPin = generateSixDigitPin();
        wrongAttempts = 0;
        verifiedClientId = null;
        isDestroyed = false;

        mqttClient = await connectMqtt();
        const toSenderTopic = `${TOPIC_PREFIX}/${roomId}/to-sender`;

        mqttClient.subscribe(toSenderTopic, (err) => {
          if (err) toast("Signaling subscription error.");
        });

        mqttClient.on("message", async (topic, rawPayload) => {
          if (topic !== toSenderTopic) return;
          let msg;
          try {
            msg = JSON.parse(rawPayload.toString());
          } catch {
            return;
          }

          const cid = msg.clientId;
          if (!cid) return;

          if (isDestroyed) {
            publishToReceiver(cid, { type: "destroyed", reason: "revoked" });
            return;
          }

          if (msg.type === "hello") {
            if (verifiedClientId && verifiedClientId !== cid) {
              publishToReceiver(cid, { type: "busy" });
              return;
            }
            const nonce = randomHex(8);
            pendingChallenges.set(cid, nonce);
            publishToReceiver(cid, {
              type: "challenge",
              nonce,
              attemptsLeft: MAX_PIN_ATTEMPTS - wrongAttempts,
            });
          } else if (msg.type === "auth") {
            if (verifiedClientId) {
              publishToReceiver(cid, { type: "busy" });
              return;
            }
            const nonce = pendingChallenges.get(cid);
            if (!nonce) return;

            const expectedProof = sha256Hex(`${senderPin}:${nonce}:${roomId}`);
            if (msg.proof === expectedProof) {
              verifiedClientId = cid;
              pendingChallenges.clear();
              publishToReceiver(cid, { type: "auth-ok" });
              await startSenderWebRTC(cid);
            } else {
              wrongAttempts += 1;
              $("sender-attempts").textContent = `${wrongAttempts} / ${MAX_PIN_ATTEMPTS} wrong`;

              if (wrongAttempts >= MAX_PIN_ATTEMPTS) {
                publishToReceiver(cid, { type: "destroyed", reason: "attempts" });
                destroyRoom(
                  "3 incorrect PIN attempts detected. The link, QR code, and PIN were automatically destroyed."
                );
              } else {
                const nextNonce = randomHex(8);
                pendingChallenges.set(cid, nextNonce);
                publishToReceiver(cid, {
                  type: "auth-fail",
                  nonce: nextNonce,
                  attemptsLeft: MAX_PIN_ATTEMPTS - wrongAttempts,
                });
              }
            }
          } else if (msg.type === "webrtc-answer" && cid === verifiedClientId && peerConn) {
            await peerConn.setRemoteDescription(new RTCSessionDescription(msg.sdp));
          } else if (msg.type === "webrtc-ice" && cid === verifiedClientId && peerConn && msg.candidate) {
            try {
              await peerConn.addIceCandidate(new RTCIceCandidate(msg.candidate));
            } catch {}
          }
        });

        const shareUrl = buildShareUrl(roomId);
        $("sender-pin").textContent = senderPin;
        $("share-link-input").value = shareUrl;
        $("sender-attempts").textContent = `0 / ${MAX_PIN_ATTEMPTS} wrong`;
        $("sender-state").textContent = "Waiting for receiver...";
        renderQr(shareUrl);

        senderHasActiveShare = true;
        hide($("btn-back-from-sender"));
        hide($("sender-pick-section"));
        show($("sender-share-section"));
        updateNetworkIndicator("Waiting for receiver");
      } catch (err) {
        toast(err.message || "Failed to initialize share.");
      } finally {
        btn.disabled = false;
        btn.textContent = "Generate Link, QR & PIN";
      }
    });
  }

  // =========================================================================
  // RECEIVER FLOW
  // =========================================================================
  function setRobotsMeta(contentValue) {
    const robotsEl = $("meta-robots");
    if (robotsEl) {
      robotsEl.setAttribute("content", contentValue);
    }
  }

  function initReceiver(roomId) {
    setRobotsMeta("noindex, nofollow");
    showView("receiver");
    updateNetworkIndicator("Connecting to room...");

    if (isRoomDestroyedLocally(roomId)) {
      showReceiverDestroyed(
        "Link Destroyed",
        "This link/QR has already been used or destroyed and can no longer be accessed."
      );
      return;
    }

    const clientId = randomHex(6);
    const pinInput = $("recv-pin-input");
    const verifyBtn = $("btn-verify-pin");
    const pinError = $("recv-pin-error");
    const attemptsHint = $("recv-attempts-hint");

    let mqttClient = null;
    let peerConn = null;
    let currentNonce = null;
    let roomDead = false;
    let handshakeTimeout = null;
    const queuedIce = [];

    // Transfer reception state
    let manifestFiles = [];
    let totalExpectedBytes = 0;
    let totalReceivedBytes = 0;
    let activeFileIndex = -1;
    let activeChunks = [];
    let completedCount = 0;
    let transferCompleted = false;

    function showReceiverDestroyed(title, message) {
      if (roomDead || transferCompleted) return;
      roomDead = true;
      markRoomDestroyedLocally(roomId);
      clearTimeout(handshakeTimeout);
      try {
        if (peerConn) peerConn.close();
      } catch {}
      try {
        if (mqttClient) mqttClient.end(true);
      } catch {}

      hide($("recv-pin-section"));
      hide($("recv-transfer-section"));
      $("recv-destroyed-title").textContent = title;
      $("recv-destroyed-msg").textContent = message;
      show($("recv-destroyed-section"));
      updateNetworkIndicator("Link unavailable");
    }

    function publishToSender(payload) {
      if (!mqttClient || !mqttClient.connected) return;
      mqttClient.publish(`${TOPIC_PREFIX}/${roomId}/to-sender`, JSON.stringify({ ...payload, clientId }));
    }

    function showPinError(msg) {
      pinError.textContent = msg;
      show(pinError);
    }

    pinInput.addEventListener("input", () => {
      pinInput.value = pinInput.value.replace(/\D/g, "").slice(0, 6);
      hide(pinError);
    });

    pinInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") verifyBtn.click();
    });

    verifyBtn.disabled = true;
    verifyBtn.textContent = "Contacting sender...";

    handshakeTimeout = setTimeout(() => {
      if (!currentNonce && !roomDead) {
        showReceiverDestroyed(
          "Sender Offline or Link Expired",
          "Could not reach the sender. Both devices must be online, or this link/QR has already been destroyed."
        );
      }
    }, 10000);

    connectMqtt()
      .then((client) => {
        if (roomDead) {
          client.end(true);
          return;
        }
        mqttClient = client;

        const myTopic = `${TOPIC_PREFIX}/${roomId}/to-recv/${clientId}`;
        const statusTopic = `${TOPIC_PREFIX}/${roomId}/status`;

        mqttClient.subscribe([myTopic, statusTopic], () => {
          publishToSender({ type: "hello" });
        });

        mqttClient.on("message", async (topic, rawPayload) => {
          if (roomDead) return;
          let msg;
          try {
            msg = JSON.parse(rawPayload.toString());
          } catch {
            return;
          }

          if (topic === statusTopic && msg.destroyed) {
            showReceiverDestroyed(
              "Link & QR Destroyed",
              msg.reason === "completed"
                ? "This transfer has already been completed and the link is no longer usable."
                : "This share link/QR has been destroyed."
            );
            return;
          }

          if (topic !== myTopic) return;

          if (msg.type === "destroyed") {
            const text =
              msg.reason === "attempts"
                ? "3 wrong PIN attempts entered. The link, QR code, and PIN have been permanently destroyed."
                : "This share link/QR has been destroyed and is no longer usable.";
            showReceiverDestroyed("Link & QR Destroyed", text);
            return;
          }

          if (msg.type === "busy") {
            showReceiverDestroyed(
              "Transfer Already Active",
              "Another receiver is already using this one-time share link."
            );
            return;
          }

          if (msg.type === "challenge") {
            clearTimeout(handshakeTimeout);
            currentNonce = msg.nonce;
            verifyBtn.disabled = false;
            verifyBtn.textContent = "Verify PIN & Start Transfer";
            attemptsHint.textContent = `Attempts remaining: ${msg.attemptsLeft} of ${MAX_PIN_ATTEMPTS}`;
            updateNetworkIndicator("Waiting for PIN");
            pinInput.focus();
            return;
          }

          if (msg.type === "auth-fail") {
            currentNonce = msg.nonce;
            verifyBtn.disabled = false;
            verifyBtn.textContent = "Verify PIN & Start Transfer";
            pinInput.value = "";
            pinInput.focus();
            showPinError(`Incorrect PIN. ${msg.attemptsLeft} attempt(s) remaining before link is destroyed.`);
            attemptsHint.textContent = `Attempts remaining: ${msg.attemptsLeft} of ${MAX_PIN_ATTEMPTS}`;
            return;
          }

          if (msg.type === "auth-ok") {
            hide($("recv-pin-section"));
            show($("recv-transfer-section"));
            $("recv-state").textContent = "PIN verified! Establishing secure connection...";
            updateNetworkIndicator("Connecting P2P...");
            return;
          }

          if (msg.type === "webrtc-offer") {
            await handleOffer(msg.sdp);
            return;
          }

          if (msg.type === "webrtc-ice" && msg.candidate) {
            if (peerConn && peerConn.remoteDescription) {
              try {
                await peerConn.addIceCandidate(new RTCIceCandidate(msg.candidate));
              } catch {}
            } else {
              queuedIce.push(msg.candidate);
            }
          }
        });
      })
      .catch((err) => {
        showReceiverDestroyed("Connection Error", err.message);
      });

    verifyBtn.addEventListener("click", () => {
      if (!currentNonce) return;
      const pin = pinInput.value.trim();
      if (!/^\d{6}$/.test(pin)) {
        showPinError("Please enter a valid 6-digit numeric PIN.");
        return;
      }
      verifyBtn.disabled = true;
      verifyBtn.textContent = "Verifying...";
      const proof = sha256Hex(`${pin}:${currentNonce}:${roomId}`);
      publishToSender({ type: "auth", proof });
    });

    function renderReceiverManifest(files) {
      const list = $("recv-files-list");
      list.innerHTML = "";
      files.forEach((f) => {
        const li = document.createElement("li");
        li.className = "file-item";
        li.id = `recv-file-${f.index}`;
        li.innerHTML = `
          <span class="file-name"></span>
          <span class="file-meta">
            <span>${formatBytes(f.size)}</span>
            <span class="file-action">Waiting...</span>
          </span>
        `;
        li.querySelector(".file-name").textContent = f.name;
        list.appendChild(li);
      });
      show($("recv-files-wrap"));
    }

    function triggerDownload(url, filename) {
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    }

    function finalizeReceivedFile(index, dc) {
      const meta = manifestFiles[index];
      const blob = new Blob(activeChunks, { type: meta.mime });
      activeChunks = [];
      const blobUrl = URL.createObjectURL(blob);

      const row = $(`recv-file-${index}`);
      if (row) {
        const actionEl = row.querySelector(".file-action");
        actionEl.innerHTML = "";
        const btn = document.createElement("button");
        btn.className = "btn btn-primary btn-small";
        btn.type = "button";
        btn.textContent = "Download";
        btn.addEventListener("click", () => triggerDownload(blobUrl, meta.name));
        actionEl.appendChild(btn);
      }

      // Auto-trigger download with small stagger for multiple files
      setTimeout(() => triggerDownload(blobUrl, meta.name), index * 250);

      completedCount += 1;
      if (completedCount === manifestFiles.length) {
        transferCompleted = true;
        $("recv-state").textContent = "All files received! Link & QR destroyed.";
        $("recv-progress-label").textContent = "Complete (100%)";
        $("recv-progress-pct").textContent = "100%";
        $("recv-progress-bar").style.width = "100%";
        updateNetworkIndicator("Transfer complete");
        markRoomDestroyedLocally(roomId);

        // Notify sender so sender immediately destroys link, QR, and PIN
        if (dc && dc.readyState === "open") {
          dc.send(JSON.stringify({ type: "transfer-complete-ack" }));
        }
        try {
          if (mqttClient) mqttClient.end(true);
        } catch {}
      }
    }

    async function handleOffer(sdp) {
      peerConn = new RTCPeerConnection({ iceServers: ICE_SERVERS });

      peerConn.onicecandidate = (event) => {
        if (event.candidate) {
          publishToSender({ type: "webrtc-ice", candidate: event.candidate });
        }
      };

      peerConn.oniceconnectionstatechange = () => {
        if (!peerConn) return;
        const st = peerConn.iceConnectionState;
        if (st === "connected" || st === "completed") {
          $("recv-state").textContent = "Connected directly (P2P)";
          updateNetworkIndicator("Transferring...");
        } else if ((st === "failed" || st === "disconnected") && completedCount < manifestFiles.length) {
          $("recv-state").textContent = "Connection lost before transfer finished.";
        }
      };

      peerConn.ondatachannel = (event) => {
        const dc = event.channel;
        dc.binaryType = "arraybuffer";

        dc.onmessage = async (msgEvent) => {
          if (typeof msgEvent.data === "string") {
            const msg = JSON.parse(msgEvent.data);
            if (msg.type === "manifest") {
              manifestFiles = msg.files;
              totalExpectedBytes = msg.totalBytes;
              totalReceivedBytes = 0;
              completedCount = 0;
              renderReceiverManifest(manifestFiles);
            } else if (msg.type === "file-start") {
              activeFileIndex = msg.index;
              activeChunks = [];
              const row = $(`recv-file-${msg.index}`);
              if (row) row.querySelector(".file-action").textContent = "Receiving...";
              $("recv-progress-label").textContent = `Receiving (${msg.index + 1}/${manifestFiles.length}): ${msg.name}`;
            } else if (msg.type === "file-end") {
              finalizeReceivedFile(msg.index, dc);
            }
          } else {
            const chunk =
              msgEvent.data instanceof Blob
                ? new Uint8Array(await msgEvent.data.arrayBuffer())
                : new Uint8Array(msgEvent.data);
            activeChunks.push(chunk);
            totalReceivedBytes += chunk.byteLength;
            const pct =
              totalExpectedBytes === 0
                ? 100
                : Math.min(100, Math.round((totalReceivedBytes / totalExpectedBytes) * 100));
            $("recv-progress-pct").textContent = `${pct}%`;
            $("recv-progress-bar").style.width = `${pct}%`;
          }
        };
      };

      await peerConn.setRemoteDescription(new RTCSessionDescription(sdp));
      while (queuedIce.length > 0) {
        const cand = queuedIce.shift();
        try {
          await peerConn.addIceCandidate(new RTCIceCandidate(cand));
        } catch {}
      }

      const answer = await peerConn.createAnswer();
      await peerConn.setLocalDescription(answer);
      publishToSender({ type: "webrtc-answer", sdp: peerConn.localDescription });
    }
  }

  // =========================================================================
  // HOME & NAVIGATION FLOW
  // =========================================================================
  function initHomeNavigation() {
    const joinInput = $("join-room-input");
    const joinError = $("join-room-error");

    function openHome() {
      if (senderHasActiveShare) {
        toast("Cancel or finish your active share first.");
        return;
      }
      showView("home");
      updateNetworkIndicator("Online");
    }

    function openReceiveJoin() {
      if (senderHasActiveShare) {
        toast("Cancel or finish your active share first.");
        return;
      }
      hide(joinError);
      joinInput.value = "";
      showView("receive-join");
      updateNetworkIndicator("Enter room link");
      joinInput.focus();
    }

    function openSend() {
      initSender();
    }

    $("brand-home-link").addEventListener("click", (e) => {
      e.preventDefault();
      if (window.location.search.includes("room=") || !$("receiver-view").classList.contains("hidden")) {
        window.location.href = window.location.pathname;
        return;
      }
      openHome();
    });

    $("btn-go-send").addEventListener("click", openSend);
    $("btn-go-receive").addEventListener("click", openReceiveJoin);
    $("nav-send-btn").addEventListener("click", openSend);
    $("nav-recv-btn").addEventListener("click", openReceiveJoin);
    $("footer-send-link").addEventListener("click", openSend);
    $("footer-recv-link").addEventListener("click", openReceiveJoin);
    $("footer-how-link").addEventListener("click", (e) => {
      e.preventDefault();
      if (!senderHasActiveShare && !window.location.search.includes("room=")) {
        openHome();
        $("how-it-works").scrollIntoView({ behavior: "smooth" });
      } else {
        window.location.href = `${window.location.pathname}#how-it-works`;
      }
    });
    $("footer-faq-link").addEventListener("click", (e) => {
      e.preventDefault();
      if (!senderHasActiveShare && !window.location.search.includes("room=")) {
        openHome();
        $("faq").scrollIntoView({ behavior: "smooth" });
      } else {
        window.location.href = `${window.location.pathname}#faq`;
      }
    });

    $("btn-back-from-join").addEventListener("click", openHome);
    $("btn-back-from-sender").addEventListener("click", openHome);

    joinInput.addEventListener("input", () => hide(joinError));
    joinInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") $("btn-join-room").click();
    });

    $("btn-join-room").addEventListener("click", () => {
      const parsedId = parseRoomInput(joinInput.value);
      if (!parsedId) {
        joinError.textContent = "Please paste a valid share link (with ?room=...) or room code.";
        show(joinError);
        return;
      }
      initReceiver(parsedId);
    });
  }

  // =========================================================================
  // ENTRYPOINT
  // =========================================================================
  window.addEventListener("DOMContentLoaded", () => {
    initHomeNavigation();

    const params = new URLSearchParams(window.location.search);
    const roomId = params.get("room");
    if (roomId && /^[a-f0-9]{8,32}$/i.test(roomId)) {
      initReceiver(roomId);
    } else {
      showView("home");
      updateNetworkIndicator("Online");
    }
  });
})();
