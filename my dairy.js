
  (function(){
    // Constants
    const DB_NAME = "ColorfulDiaryVaultDB";
    const VAULT_STORE = "vault_meta";
    const ENTRIES_STORE = "diary_entries_encrypted_v2";
    let currentUnlocked = false;
    let masterCryptoKey = null;
    let allEntries = [];
    let nextId = 1;
    let currentMediaTemp = [];
    let pendingEntryIdForModal = null;
    
    // Voice Recording
    let mediaRecorder = null;
    let audioChunks = [];
    let recordingStartTime = null;
    let recordingTimerInterval = null;
    let isRecording = false;

    // DOM elements
    const vaultCreateScreen = document.getElementById('vaultCreateScreen');
    const vaultUnlockScreen = document.getElementById('vaultUnlockScreen');
    const diaryMainScreen = document.getElementById('diaryMainScreen');
    const createVaultBtn = document.getElementById('createVaultBtn');
    const unlockVaultBtn = document.getElementById('unlockVaultBtn');
    const logoutBtn = document.getElementById('logoutBtn');
    const vaultPasswordInput = document.getElementById('vaultPassword');
    const unlockPasswordInput = document.getElementById('unlockPassword');
    const vaultErrorSpan = document.getElementById('vaultError');
    const unlockErrorSpan = document.getElementById('unlockError');
    const entryDate = document.getElementById('entryDate');
    const entryMood = document.getElementById('entryMood');
    const entryText = document.getElementById('entryText');
    const entryPasswordInput = document.getElementById('entryPassword');
    const entryTitlePreview = document.getElementById('entryTitlePreview');
    const searchInput = document.getElementById('searchInput');
    const clearSearch = document.getElementById('clearSearch');
    const entriesContainer = document.getElementById('entriesContainer');
    const saveEntryBtn = document.getElementById('saveEntryBtn');
    const photoInput = document.getElementById('photoInput');
    const videoInput = document.getElementById('videoInput');
    const uploadPhotoBtn = document.getElementById('uploadPhotoBtn');
    const uploadVideoBtn = document.getElementById('uploadVideoBtn');
    const pendingMediaPreview = document.getElementById('pendingMediaPreview');
    const startRecordBtn = document.getElementById('startRecordBtn');
    const stopRecordBtn = document.getElementById('stopRecordBtn');
    const recordingTimer = document.getElementById('recordingTimer');
    const recordingWave = document.getElementById('recordingWave');
    
    // Modal
    const modal = document.getElementById('entryModal');
    const closeModalBtn = document.getElementById('closeModalBtn');
    const modalTitle = document.getElementById('modalTitle');
    const modalDateMood = document.getElementById('modalDateMood');
    const passwordPromptArea = document.getElementById('passwordPromptArea');
    const entrySecureContentDiv = document.getElementById('entrySecureContent');
    const modalFullContent = document.getElementById('modalFullContent');
    const modalMedia = document.getElementById('modalMedia');
    const entryUnlockPassword = document.getElementById('entryUnlockPassword');
    const verifyEntryPasswordBtn = document.getElementById('verifyEntryPasswordBtn');
    const entryPassErrorSpan = document.getElementById('entryPassError');

    function showToast(message, isError = false) {
      const toast = document.createElement('div');
      toast.className = 'toast';
      toast.style.background = isError ? 'linear-gradient(135deg, #FF6B6B, #c0392b)' : 'linear-gradient(135deg, #6BCB77, #28a745)';
      toast.innerHTML = `<i class="fas ${isError ? 'fa-exclamation-triangle' : 'fa-check-circle'}"></i> ${message}`;
      document.body.appendChild(toast);
      setTimeout(() => toast.remove(), 2500);
    }

    // IndexedDB Helpers
    function openDB() {
      return new Promise((resolve, reject) => {
        const request = indexedDB.open(DB_NAME, 4);
        request.onerror = () => reject(request.error);
        request.onsuccess = () => resolve(request.result);
        request.onupgradeneeded = (e) => {
          const db = e.target.result;
          if (!db.objectStoreNames.contains(VAULT_STORE)) db.createObjectStore(VAULT_STORE);
          if (!db.objectStoreNames.contains(ENTRIES_STORE)) {
            db.createObjectStore(ENTRIES_STORE, { keyPath: "id", autoIncrement: true });
          }
        };
      });
    }

    async function doesVaultExist() {
      const db = await openDB();
      return new Promise((resolve) => {
        const tx = db.transaction(VAULT_STORE, 'readonly');
        const store = tx.objectStore(VAULT_STORE);
        const hashReq = store.get('vaultHash');
        hashReq.onsuccess = () => resolve(!!hashReq.result);
        hashReq.onerror = () => resolve(false);
      });
    }

    async function createVault(password) {
      if (!password || password.length < 8) throw new Error("Password must be >=8 chars");
      const salt = window.crypto.getRandomValues(new Uint8Array(16));
      const enc = new TextEncoder();
      const keyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
      const derivedBits = await window.crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 130000, hash: "SHA-256" }, keyMaterial, 256);
      const hashHex = Array.from(new Uint8Array(derivedBits)).map(b => b.toString(16).padStart(2,'0')).join('');
      const db = await openDB();
      return new Promise((resolve, reject) => {
        const tx = db.transaction(VAULT_STORE, 'readwrite');
        const store = tx.objectStore(VAULT_STORE);
        store.put(hashHex, 'vaultHash');
        store.put(Array.from(salt), 'vaultSalt');
        tx.oncomplete = () => resolve();
        tx.onerror = () => reject(tx.error);
      });
    }

    async function unlockVaultAndGetKey(password) {
      const db = await openDB();
      const tx = db.transaction(VAULT_STORE, 'readonly');
      const store = tx.objectStore(VAULT_STORE);
      const storedHash = await new Promise(resolve => { const r = store.get('vaultHash'); r.onsuccess = () => resolve(r.result); });
      const storedSaltArr = await new Promise(resolve => { const r = store.get('vaultSalt'); r.onsuccess = () => resolve(r.result); });
      if (!storedHash || !storedSaltArr) throw new Error("No vault");
      const salt = new Uint8Array(storedSaltArr);
      const enc = new TextEncoder();
      const keyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
      const derivedBits = await window.crypto.subtle.deriveBits({ name: "PBKDF2", salt, iterations: 130000, hash: "SHA-256" }, keyMaterial, 256);
      const hashHex = Array.from(new Uint8Array(derivedBits)).map(b => b.toString(16).padStart(2,'0')).join('');
      if (hashHex !== storedHash) throw new Error("Wrong master password");
      const aesKeyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(password + "::diaryAES"), "PBKDF2", false, ["deriveKey"]);
      const aesKey = await window.crypto.subtle.deriveKey({ name: "PBKDF2", salt, iterations: 130000, hash: "SHA-256" }, aesKeyMaterial, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
      return aesKey;
    }

    async function encryptObject(obj, key) {
      const iv = window.crypto.getRandomValues(new Uint8Array(12));
      const encoded = new TextEncoder().encode(JSON.stringify(obj));
      const encrypted = await window.crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoded);
      return { encrypted: Array.from(new Uint8Array(encrypted)), iv: Array.from(iv) };
    }
    async function decryptObject(encryptedArray, ivArray, key) {
      const decrypted = await window.crypto.subtle.decrypt({ name: "AES-GCM", iv: new Uint8Array(ivArray) }, key, new Uint8Array(encryptedArray));
      return JSON.parse(new TextDecoder().decode(decrypted));
    }

    async function saveEntryToDB(entryObj, masterKey, entryPlainPassword) {
      const enc = new TextEncoder();
      const saltEntry = window.crypto.getRandomValues(new Uint8Array(12));
      const entryKeyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(entryPlainPassword), "PBKDF2", false, ["deriveBits"]);
      const entryDerived = await window.crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltEntry, iterations: 80000, hash: "SHA-256" }, entryKeyMaterial, 256);
      const entryHashHex = Array.from(new Uint8Array(entryDerived)).map(b => b.toString(16).padStart(2,'0')).join('');
      
      const dataToEncrypt = { date: entryObj.date, mood: entryObj.mood, fullText: entryObj.fullText, mediaArray: entryObj.mediaArray, title: entryObj.title };
      const { encrypted, iv } = await encryptObject(dataToEncrypt, masterKey);
      const db = await openDB();
      const tx = db.transaction(ENTRIES_STORE, 'readwrite');
      const store = tx.objectStore(ENTRIES_STORE);
      await new Promise((resolve, reject) => {
        const req = store.put({ id: entryObj.id, encryptedData: encrypted, iv: iv, entryHash: entryHashHex, entrySalt: Array.from(saltEntry), timestamp: Date.now() });
        req.onsuccess = resolve;
        req.onerror = reject;
      });
    }

    async function loadAllEntries(masterKey) {
      const db = await openDB();
      const tx = db.transaction(ENTRIES_STORE, 'readonly');
      const store = tx.objectStore(ENTRIES_STORE);
      const allRecords = await new Promise(resolve => { const req = store.getAll(); req.onsuccess = () => resolve(req.result); });
      const entriesList = [];
      for (let rec of allRecords) {
        try {
          const decryptedMeta = await decryptObject(rec.encryptedData, rec.iv, masterKey);
          entriesList.push({ id: rec.id, date: decryptedMeta.date, mood: decryptedMeta.mood, fullText: "[Locked - requires password]", mediaArray: [], title: decryptedMeta.title, entryHash: rec.entryHash, entrySalt: rec.entrySalt, realFullText: decryptedMeta.fullText, realMedia: decryptedMeta.mediaArray });
        } catch(e) { console.warn("corrupt"); }
      }
      entriesList.sort((a,b)=> new Date(b.date) - new Date(a.date));
      return entriesList;
    }

    // Download Entry as ZIP
    async function downloadEntry(entry) {
      try {
        const zip = new JSZip();
        const safeTitle = entry.title.replace(/[^a-z0-9]/gi, '_').substring(0, 30);
        const folder = zip.folder(`Diary_${entry.date}_${safeTitle}`);
        
        const contentText = `✨ COLORFUL DIARY ENTRY ✨\n\n📅 Date: ${entry.date}\n😊 Mood: ${entry.mood}\n📝 Title: ${entry.title}\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n💖 CONTENT 💖\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n${entry.realFullText}\n\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n🎉 End of Entry 🎉`;
        folder.file("entry_content.txt", contentText);
        
        const metadata = {
          id: entry.id,
          title: entry.title,
          date: entry.date,
          mood: entry.mood,
          fullText: entry.realFullText,
          mediaCount: entry.realMedia ? entry.realMedia.length : 0,
          exportDate: new Date().toISOString()
        };
        folder.file("metadata.json", JSON.stringify(metadata, null, 2));
        
        if (entry.realMedia && entry.realMedia.length > 0) {
          for (let i = 0; i < entry.realMedia.length; i++) {
            const media = entry.realMedia[i];
            const ext = media.type === 'image' ? 'jpg' : (media.type === 'video' ? 'mp4' : 'webm');
            const filename = `media_${i + 1}.${ext}`;
            try {
              const response = await fetch(media.data);
              const blob = await response.blob();
              folder.file(filename, blob);
            } catch(e) {
              console.warn(`Failed to add ${filename}`, e);
            }
          }
        }
        
        const zipBlob = await zip.generateAsync({ type: "blob" });
        const url = URL.createObjectURL(zipBlob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `diary_entry_${entry.date}_${safeTitle}.zip`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast(`🎉 Downloaded: ${entry.title} 🎉`);
      } catch (err) {
        console.error(err);
        showToast("Download failed: " + err.message, true);
      }
    }

    function renderCompactEntries(filter = "") {
      let filtered = allEntries.filter(entry => {
        const lower = filter.toLowerCase();
        return entry.date.includes(lower) || entry.title.toLowerCase().includes(lower);
      });
      entriesContainer.innerHTML = "";
      if(filtered.length === 0) { entriesContainer.innerHTML = "<div style='text-align:center;padding:40px;color:#e67e22;font-weight:bold'>✨ No entries found ✨</div>"; return; }
      filtered.forEach(entry => {
        const card = document.createElement('div');
        card.className = "entry-card-compact";
        card.innerHTML = `
          <div class="entry-info" data-id="${entry.id}">
            <div class="entry-title"><i class="fas fa-lock" style="color:#FF6B6B;"></i> ${escapeHtml(entry.title.length>70?entry.title.substring(0,70)+'...':entry.title)}</div>
            <div class="entry-meta"><span><i class="far fa-calendar"></i> ${entry.date}</span> <span><i class="fas fa-smile"></i> ${entry.mood}</span></div>
          </div>
          <div class="entry-actions">
            <button class="icon-btn open-entry" data-id="${entry.id}"><i class="fas fa-eye"></i></button>
            <button class="icon-btn download" data-id="${entry.id}"><i class="fas fa-download"></i></button>
            <button class="icon-btn delete" data-id="${entry.id}"><i class="fas fa-trash-alt"></i></button>
          </div>
        `;
        entriesContainer.appendChild(card);
      });
      document.querySelectorAll('.open-entry').forEach(btn => {
        btn.addEventListener('click', (e) => { e.stopPropagation(); const id = parseInt(btn.dataset.id); promptEntryPasswordAndOpen(id); });
      });
      document.querySelectorAll('.download').forEach(btn => {
        btn.addEventListener('click', async (e) => { e.stopPropagation(); const id = parseInt(btn.dataset.id); await handleDownloadWithPassword(id); });
      });
      document.querySelectorAll('.delete').forEach(btn => {
        btn.addEventListener('click', async (e) => { e.stopPropagation(); const id = parseInt(btn.dataset.id); if(confirm("Delete entry forever?")) await deleteEntryById(id); });
      });
      document.querySelectorAll('.entry-info').forEach(el => {
        el.addEventListener('click', () => { const id = parseInt(el.dataset.id); promptEntryPasswordAndOpen(id); });
      });
    }

    async function handleDownloadWithPassword(entryId) {
      const entry = allEntries.find(e => e.id === entryId);
      if(!entry) return;
      const pass = prompt(`🎨 Enter password for entry "${entry.title}":`);
      if(!pass) return;
      const enc = new TextEncoder();
      const saltEntry = new Uint8Array(entry.entrySalt);
      const keyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveBits"]);
      const derivedBits = await window.crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltEntry, iterations: 80000, hash: "SHA-256" }, keyMaterial, 256);
      const hashHex = Array.from(new Uint8Array(derivedBits)).map(b => b.toString(16).padStart(2,'0')).join('');
      if(hashHex !== entry.entryHash) {
        showToast("Incorrect entry password!", true);
        return;
      }
      const fullEntry = { ...entry, realFullText: entry.realFullText, realMedia: entry.realMedia };
      await downloadEntry(fullEntry);
    }

    async function deleteEntryById(id) {
      const db = await openDB();
      const tx = db.transaction(ENTRIES_STORE, 'readwrite');
      const store = tx.objectStore(ENTRIES_STORE);
      await new Promise((resolve, reject) => { const req = store.delete(id); req.onsuccess = resolve; req.onerror = reject; });
      allEntries = allEntries.filter(e => e.id !== id);
      renderCompactEntries(searchInput.value);
      showToast("🗑️ Entry deleted");
    }

    async function promptEntryPasswordAndOpen(entryId) {
      const entry = allEntries.find(e => e.id === entryId);
      if(!entry) return;
      pendingEntryIdForModal = entryId;
      modalTitle.innerText = entry.title;
      modalDateMood.innerHTML = `<i class="far fa-calendar"></i> ${entry.date} &nbsp;|&nbsp; <i class="fas fa-smile"></i> ${entry.mood}`;
      passwordPromptArea.style.display = "block";
      entrySecureContentDiv.style.display = "none";
      entryUnlockPassword.value = "";
      entryPassErrorSpan.innerText = "";
      modal.classList.add('active');
    }

    verifyEntryPasswordBtn.onclick = async () => {
      const entryId = pendingEntryIdForModal;
      const entry = allEntries.find(e => e.id === entryId);
      if(!entry) { modal.classList.remove('active'); return; }
      const providedPass = entryUnlockPassword.value;
      if(!providedPass) { entryPassErrorSpan.innerText = "Please enter entry password"; return; }
      const enc = new TextEncoder();
      const saltEntry = new Uint8Array(entry.entrySalt);
      const keyMaterial = await window.crypto.subtle.importKey("raw", enc.encode(providedPass), "PBKDF2", false, ["deriveBits"]);
      const derivedBits = await window.crypto.subtle.deriveBits({ name: "PBKDF2", salt: saltEntry, iterations: 80000, hash: "SHA-256" }, keyMaterial, 256);
      const hashHex = Array.from(new Uint8Array(derivedBits)).map(b => b.toString(16).padStart(2,'0')).join('');
      if(hashHex !== entry.entryHash) { entryPassErrorSpan.innerText = "Incorrect entry password!"; return; }
      entryPassErrorSpan.innerText = "";
      passwordPromptArea.style.display = "none";
      entrySecureContentDiv.style.display = "block";
      modalFullContent.innerText = entry.realFullText;
      modalMedia.innerHTML = "";
      if(entry.realMedia && entry.realMedia.length){
        entry.realMedia.forEach(med => {
          if(med.type === 'image') { let img = document.createElement('img'); img.src = med.data; modalMedia.appendChild(img); }
          else if(med.type === 'video') { let vid = document.createElement('video'); vid.src = med.data; vid.controls = true; vid.style.maxWidth="200px"; modalMedia.appendChild(vid); }
          else if(med.type === 'audio') { let aud = document.createElement('audio'); aud.src = med.data; aud.controls = true; modalMedia.appendChild(aud); }
        });
      }
    };

    function escapeHtml(str) { return str.replace(/[&<>]/g, function(m){ if(m==='&') return '&amp;'; if(m==='<') return '&lt;'; if(m==='>') return '&gt;'; return m;}); }

    function updateTitlePreview() { const firstLine = entryText.value.split(/\r?\n/)[0].trim(); entryTitlePreview.value = firstLine.substring(0, 65) || "(untitled)"; }
    entryText.addEventListener('input', updateTitlePreview);

    // Voice Recorder
    async function startRecording() {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        mediaRecorder = new MediaRecorder(stream);
        audioChunks = [];
        mediaRecorder.ondataavailable = (event) => { if (event.data.size > 0) audioChunks.push(event.data); };
        mediaRecorder.onstop = () => {
          const audioBlob = new Blob(audioChunks, { type: 'audio/webm' });
          const audioUrl = URL.createObjectURL(audioBlob);
          currentMediaTemp.push({ type: 'audio', data: audioUrl });
          updateMediaPreview();
          stream.getTracks().forEach(track => track.stop());
          resetRecordingUI();
          showToast("🎤 Voice note recorded!");
        };
        mediaRecorder.start(100);
        isRecording = true;
        recordingStartTime = Date.now();
        startRecordBtn.style.display = 'none';
        stopRecordBtn.style.display = 'flex';
        recordingTimer.style.display = 'block';
        recordingWave.style.display = 'inline-flex';
        if (recordingTimerInterval) clearInterval(recordingTimerInterval);
        recordingTimerInterval = setInterval(() => {
          if (isRecording && recordingStartTime) {
            const elapsed = Math.floor((Date.now() - recordingStartTime) / 1000);
            const minutes = Math.floor(elapsed / 60);
            const seconds = elapsed % 60;
            recordingTimer.textContent = `${minutes.toString().padStart(2,'0')}:${seconds.toString().padStart(2,'0')}`;
          }
        }, 1000);
      } catch (err) {
        console.error(err);
        alert("Unable to access microphone.");
      }
    }
    
    function stopRecording() {
      if (mediaRecorder && isRecording) {
        mediaRecorder.stop();
        isRecording = false;
        if (recordingTimerInterval) clearInterval(recordingTimerInterval);
      }
    }
    
    function resetRecordingUI() {
      startRecordBtn.style.display = 'flex';
      stopRecordBtn.style.display = 'none';
      recordingTimer.style.display = 'none';
      recordingWave.style.display = 'none';
      recordingTimer.textContent = '00:00';
      if (recordingTimerInterval) clearInterval(recordingTimerInterval);
    }
    
    startRecordBtn.onclick = startRecording;
    stopRecordBtn.onclick = stopRecording;

    async function addNewEntry() {
      if(!masterCryptoKey) return;
      const date = entryDate.value;
      if(!date) { alert("Select date"); return; }
      const mood = entryMood.value;
      const fullText = entryText.value.trim();
      const entryPass = entryPasswordInput.value.trim();
      if(!fullText && currentMediaTemp.length===0){ alert("Write content or add media"); return; }
      if(!entryPass) { alert("Please set an entry-level password"); return; }
      const titleRaw = fullText.split(/\r?\n/)[0].trim();
      const title = titleRaw.length ? (titleRaw.length>70?titleRaw.substring(0,70)+"...":titleRaw) : "Memory";
      const newEntryObj = { id: nextId++, date, mood, fullText: fullText, mediaArray: [...currentMediaTemp], title: title };
      await saveEntryToDB(newEntryObj, masterCryptoKey, entryPass);
      allEntries = await loadAllEntries(masterCryptoKey);
      renderCompactEntries(searchInput.value);
      entryText.value = "";
      entryPasswordInput.value = "";
      currentMediaTemp = [];
      pendingMediaPreview.innerHTML = "";
      updateTitlePreview();
      showToast("🎉 Entry saved successfully! 🎉");
    }

    uploadPhotoBtn.onclick = () => photoInput.click();
    uploadVideoBtn.onclick = () => videoInput.click();
    photoInput.onchange = (e) => { if(e.target.files[0]){ const r=new FileReader(); r.onload=(ev)=>{ currentMediaTemp.push({type:'image', data: ev.target.result}); updateMediaPreview(); }; r.readAsDataURL(e.target.files[0]); } };
    videoInput.onchange = (e) => { if(e.target.files[0]){ const r=new FileReader(); r.onload=(ev)=>{ currentMediaTemp.push({type:'video', data: ev.target.result}); updateMediaPreview(); }; r.readAsDataURL(e.target.files[0]); } };
    
    function updateMediaPreview(){ 
      pendingMediaPreview.innerHTML = currentMediaTemp.map((m,i)=>`<span style="background:linear-gradient(135deg,#FFB347,#FF8E53);padding:5px 14px;border-radius:40px;color:white;font-weight:bold;"><i class="fas ${m.type==='image'?'fa-image':m.type==='video'?'fa-video':'fa-microphone'}"></i> ${m.type}</span>`).join('');
    }

    async function afterUnlock(key) {
      masterCryptoKey = key;
      allEntries = await loadAllEntries(key);
      if(allEntries.length) nextId = Math.max(...allEntries.map(e=>e.id)) + 1;
      renderCompactEntries("");
      currentUnlocked = true;
      vaultCreateScreen.classList.add('hidden');
      vaultUnlockScreen.classList.add('hidden');
      diaryMainScreen.classList.remove('hidden');
      entryDate.value = new Date().toISOString().slice(0,10);
      updateTitlePreview();
      showToast("🌸 Welcome to your Colorful Diary! 🌸");
    }
    
    function logout() { currentUnlocked=false; masterCryptoKey=null; allEntries=[]; diaryMainScreen.classList.add('hidden'); showProperScreen(); }
    async function showProperScreen() { const exists = await doesVaultExist(); if(!exists){ vaultCreateScreen.classList.remove('hidden'); vaultUnlockScreen.classList.add('hidden'); diaryMainScreen.classList.add('hidden'); } else { vaultCreateScreen.classList.add('hidden'); vaultUnlockScreen.classList.remove('hidden'); diaryMainScreen.classList.add('hidden'); } }
    
    createVaultBtn.onclick = async () => { try{ await createVault(vaultPasswordInput.value); alert("✅ Vault created! Now unlock."); showProperScreen(); vaultPasswordInput.value=""; }catch(e){ vaultErrorSpan.innerText=e.message; } };
    unlockVaultBtn.onclick = async () => { try{ const key = await unlockVaultAndGetKey(unlockPasswordInput.value); await afterUnlock(key); unlockPasswordInput.value=""; }catch(e){ unlockErrorSpan.innerText=e.message; } };
    logoutBtn.onclick = () => logout();
    saveEntryBtn.onclick = () => addNewEntry();
    searchInput.oninput = () => renderCompactEntries(searchInput.value);
    clearSearch.onclick = () => { searchInput.value=""; renderCompactEntries(""); };
    closeModalBtn.onclick = () => { modal.classList.remove('active'); passwordPromptArea.style.display = "block"; entrySecureContentDiv.style.display = "none"; };
    modal.onclick = (e) => { if(e.target === modal) { modal.classList.remove('active'); passwordPromptArea.style.display = "block"; entrySecureContentDiv.style.display = "none"; } };
    
    showProperScreen();
  })();
