// Глобальні змінні
let publicKey = null;
let privateKey = null;
let rsaN = null; // Модуль N
let rsaE = null; // Експонента e

// ==================== Допоміжні функції ====================

/**
 * Конвертація тексту в байти (UTF-8)
 */
function textToBytes(text) {
  const encoder = new TextEncoder();
  return encoder.encode(text);
}

/**
 * Конвертація байтів в текст (UTF-8)
 */
function bytesToText(bytes) {
  const decoder = new TextDecoder();
  return decoder.decode(bytes);
}

/**
 * Читання файлу в ArrayBuffer
 */
async function fileToArrayBuffer(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = reject;
    reader.readAsArrayBuffer(file);
  });
}

/**
 * Конвертація байтів в hex-рядок
 */
function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Конвертація hex-рядка в байти
 */
function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substr(i, 2), 16);
  }
  return bytes;
}

/**
 * Конвертація байтів (Big-endian) в BigInt
 */
function bigIntFromBytes(bytes) {
  let result = 0n;
  for (let i = 0; i < bytes.length; i++) {
    result = (result << 8n) | BigInt(bytes[i]);
  }
  return result;
}

/**
 * Конвертація BigInt в байти (Big-endian)
 */
function bigIntToBytes(bigint, minLength = 0) {
  if (bigint === 0n) {
    return new Uint8Array(Math.max(1, minLength));
  }
  const bytes = [];
  let n = bigint;
  while (n > 0n) {
    bytes.unshift(Number(n & 0xffn));
    n = n >> 8n;
  }
  // Доповнити зліва нулями до minLength
  while (bytes.length < minLength) {
    bytes.unshift(0);
  }
  return new Uint8Array(bytes);
}

/**
 * Швидке піднесення до степеня за модулем (modPow)
 * base^exp mod mod
 */
function modPow(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % mod;
    }
    exp = exp >> 1n;
    base = (base * base) % mod;
  }
  return result;
}

/**
 * XOR двох BigInt через побайтове XOR
 */
function bigIntXOR(a, b) {
  const bytesA = bigIntToBytes(a);
  const bytesB = bigIntToBytes(b);
  const maxLen = Math.max(bytesA.length, bytesB.length);

  // Вирівняти довжини
  const paddedA = new Uint8Array(maxLen);
  const paddedB = new Uint8Array(maxLen);
  paddedA.set(bytesA, maxLen - bytesA.length);
  paddedB.set(bytesB, maxLen - bytesB.length);

  // XOR байтів
  const result = new Uint8Array(maxLen);
  for (let i = 0; i < maxLen; i++) {
    result[i] = paddedA[i] ^ paddedB[i];
  }

  return bigIntFromBytes(result);
}

// --- helper: base64url -> Uint8Array
function base64UrlToBytes(b64url) {
  const b64 = b64url.replace(/-/g, "+").replace(/_/g, "/")
    .padEnd(Math.ceil(b64url.length / 4) * 4, "=");
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

// --- helper: base64url number -> BigInt
function bigIntFromBase64Url(b64url) {
  const bytes = base64UrlToBytes(b64url);
  return bigIntFromBytes(bytes); // твоя функція вже є
}

async function extractRsaParams(key) {
  const jwk = await crypto.subtle.exportKey("jwk", key);
  // jwk.n і jwk.e — base64url
  const N = bigIntFromBase64Url(jwk.n);
  const E = bigIntFromBase64Url(jwk.e);
  return { N, E };
}


/**
 * Конвертація ArrayBuffer в PEM формат
 */
function arrayBufferToPem(buffer, type) {
  const base64 = btoa(String.fromCharCode(...new Uint8Array(buffer)));
  const pem = base64.match(/.{1,64}/g).join("\n");
  const header =
    type === "public"
      ? "-----BEGIN PUBLIC KEY-----\n"
      : "-----BEGIN PRIVATE KEY-----\n";
  const footer =
    type === "public"
      ? "\n-----END PUBLIC KEY-----"
      : "\n-----END PRIVATE KEY-----";
  return header + pem + footer;
}

// ==================== Генерація RSA ключів ====================

async function generateRsaKey() {
  try {
    showStatus("Генерація RSA ключів...", "info");

    const keyPair = await crypto.subtle.generateKey(
      {
        name: "RSA-OAEP",
        modulusLength: 2048,
        publicExponent: new Uint8Array([0x01, 0x00, 0x01]), // 65537
        hash: "SHA-256",
      },
      true,
      ["encrypt", "decrypt"]
    );

    publicKey = keyPair.publicKey;
    privateKey = keyPair.privateKey;

    // Витягуємо N та e
    const params = await extractRsaParams(publicKey);
    rsaN = params.N;
    rsaE = params.E;

    // Експортуємо ключі для відображення
    const publicKeyBuffer = await crypto.subtle.exportKey("spki", publicKey);
    const privateKeyBuffer = await crypto.subtle.exportKey("pkcs8", privateKey);

    document.getElementById("publicKeyPem").value = arrayBufferToPem(
      publicKeyBuffer,
      "public"
    );
    document.getElementById("privateKeyPem").value = arrayBufferToPem(
      privateKeyBuffer,
      "private"
    );

    showStatus("RSA ключі успішно згенеровані!", "success");
  } catch (error) {
    console.error("Error generating RSA key:", error);
    showStatus("Помилка генерації ключів: " + error.message, "error");
  }
}

// ==================== RSAtoy хеш-функція ====================

/**
 * Обчислення RSAtoy хешу
 */
async function computeRsaToyHash(dataBytes) {
  if (!rsaN || !rsaE) {
    throw new Error("RSA ключ не згенерований. Спочатку згенеруйте ключ.");
  }

  const BLOCK_SIZE = 32; // 256 біт = 32 байти
  const blocks = [];

  // Розбиваємо на блоки по 32 байти
  for (let i = 0; i < dataBytes.length; i += BLOCK_SIZE) {
    const block = dataBytes.slice(i, i + BLOCK_SIZE);
    // Доповнюємо останній блок нулями
    if (block.length < BLOCK_SIZE) {
      const padded = new Uint8Array(BLOCK_SIZE);
      padded.set(block, 0);
      blocks.push(padded);
    } else {
      blocks.push(block);
    }
  }

  // Якщо немає блоків (порожні дані), створюємо один блок з нулів
  if (blocks.length === 0) {
    blocks.push(new Uint8Array(BLOCK_SIZE));
  }

  // Початкове значення агрегату
  let R = 0n;

  // Ланцюгове RSA-перетворення
  for (const block of blocks) {
    // Конвертуємо блок в BigInt 
    const m = bigIntFromBytes(block);
    const r = modPow(m, rsaE, rsaN);
    R = bigIntXOR(R, r);
  }

  // Конвертуємо R_final в байти
  let hashBytes = bigIntToBytes(R);

  // Нормалізуємо до 32 байтів (256 біт)
  if (hashBytes.length > 32) {
    // Беремо молодші 32 байти
    hashBytes = hashBytes.slice(hashBytes.length - 32);
  } else if (hashBytes.length < 32) {
    // Доповнюємо зліва нулями
    const padded = new Uint8Array(32);
    padded.set(hashBytes, 32 - hashBytes.length);
    hashBytes = padded;
  }

  return bytesToHex(hashBytes);
}

// ==================== SHA-256 ====================

/**
 * Обчислення SHA-256 хешу
 */
async function computeSha256(dataBytes) {
  const hashBuffer = await crypto.subtle.digest("SHA-256", dataBytes);
  const hashArray = new Uint8Array(hashBuffer);
  return bytesToHex(hashArray);
}

// ==================== Отримання вхідних даних ====================

async function getInputData() {
  const fileInput = document.getElementById("inputFile");
  const textInput = document.getElementById("inputText");

  if (fileInput.files && fileInput.files.length > 0) {
    // Пріоритет файлу
    const file = fileInput.files[0];
    const arrayBuffer = await fileToArrayBuffer(file);
    return new Uint8Array(arrayBuffer);
  } else if (textInput.value.trim()) {
    // Текст
    return textToBytes(textInput.value);
  } else {
    throw new Error("Немає вхідних даних. Введіть текст або виберіть файл.");
  }
}

// ==================== Обробники обчислення хешів ====================

async function handleComputeRsaToy() {
  try {
    const data = await getInputData();
    const hash = await computeRsaToyHash(data);
    document.getElementById("rsaToyHash").value = hash;
    showStatus("RSAtoy хеш обчислено успішно!", "success");
  } catch (error) {
    console.error("Error computing RSAtoy hash:", error);
    showStatus("Помилка обчислення RSAtoy хешу: " + error.message, "error");
  }
}

async function handleComputeSha256() {
  try {
    const data = await getInputData();
    const hash = await computeSha256(data);
    document.getElementById("sha256Hash").value = hash;
    showStatus("SHA-256 хеш обчислено успішно!", "success");
  } catch (error) {
    console.error("Error computing SHA-256 hash:", error);
    showStatus("Помилка обчислення SHA-256 хешу: " + error.message, "error");
  }
}

async function handleComputeBoth() {
  try {
    const data = await getInputData();

    const [rsaToyHash, sha256Hash] = await Promise.all([
      computeRsaToyHash(data),
      computeSha256(data),
    ]);

    document.getElementById("rsaToyHash").value = rsaToyHash;
    document.getElementById("sha256Hash").value = sha256Hash;
    showStatus("Обидва хеші обчислено успішно!", "success");
  } catch (error) {
    console.error("Error computing hashes:", error);
    showStatus("Помилка обчислення хешів: " + error.message, "error");
  }
}

// ==================== Тести ====================

/**
 * Підрахунок відмінних бітів між двома байтовими масивами
 */
function countDifferentBits(bytes1, bytes2) {
  const minLen = Math.min(bytes1.length, bytes2.length);
  let diffBits = 0;
  for (let i = 0; i < minLen; i++) {
    const xor = bytes1[i] ^ bytes2[i];
    // Підрахунок встановлених бітів
    for (let j = 0; j < 8; j++) {
      if (xor & (1 << j)) {
        diffBits++;
      }
    }
  }
  return diffBits;
}

/**
 * Підрахунок відмінних байтів
 */
function countDifferentBytes(bytes1, bytes2) {
  const minLen = Math.min(bytes1.length, bytes2.length);
  let diffBytes = 0;
  for (let i = 0; i < minLen; i++) {
    if (bytes1[i] !== bytes2[i]) {
      diffBytes++;
    }
  }
  return diffBytes;
}

/**
 * Зміна одного біта у випадковому місці
 */
function flipOneBit(data) {
  const modified = new Uint8Array(data);
  const byteIndex = Math.floor(Math.random() * data.length);
  const bitIndex = Math.floor(Math.random() * 8);
  modified[byteIndex] ^= 1 << bitIndex;
  return modified;
}
function fillRandomBytes(arr) {
  const MAX = 65536; // ліміт WebCrypto
  for (let i = 0; i < arr.length; i += MAX) {
    crypto.getRandomValues(arr.subarray(i, i + MAX));
  }
}
async function runAvalancheTest() {
  try {
    const originalData = await getInputData();
    if (originalData.length === 0) {
      throw new Error("Вхідні дані порожні");
    }

    showStatus("Виконання Avalanche тесту...", "info");
    const results = [];
    results.push("=== Avalanche Test ===\n");
    results.push(`Розмір вхідних даних: ${originalData.length} байт\n`);

    // Обчислюємо оригінальні хеші
    const originalRsaToyHex = await computeRsaToyHash(originalData);
    const originalSha256Hex = await computeSha256(originalData);

    const originalRsaToyBytes = hexToBytes(originalRsaToyHex);
    const originalSha256Bytes = hexToBytes(originalSha256Hex);

    results.push(`Оригінальний RSAtoy: ${originalRsaToyHex}\n`);
    results.push(`Оригінальний SHA-256: ${originalSha256Hex}\n\n`);

    // Змінюємо один біт
    const modifiedData = flipOneBit(originalData);

    // Обчислюємо хеші для змінених даних
    const modifiedRsaToyHex = await computeRsaToyHash(modifiedData);
    const modifiedSha256Hex = await computeSha256(modifiedData);

    const modifiedRsaToyBytes = hexToBytes(modifiedRsaToyHex);
    const modifiedSha256Bytes = hexToBytes(modifiedSha256Hex);

    results.push(`Змінений RSAtoy: ${modifiedRsaToyHex}\n`);
    results.push(`Змінений SHA-256: ${modifiedSha256Hex}\n\n`);

    // Підрахунок відмінностей
    const rsaToyDiffBits = countDifferentBits(
      originalRsaToyBytes,
      modifiedRsaToyBytes
    );
    const rsaToyDiffBytes = countDifferentBytes(
      originalRsaToyBytes,
      modifiedRsaToyBytes
    );
    const rsaToyTotalBits = originalRsaToyBytes.length * 8;
    const rsaToyPercent = ((rsaToyDiffBits / rsaToyTotalBits) * 100).toFixed(2);

    const sha256DiffBits = countDifferentBits(
      originalSha256Bytes,
      modifiedSha256Bytes
    );
    const sha256DiffBytes = countDifferentBytes(
      originalSha256Bytes,
      modifiedSha256Bytes
    );
    const sha256TotalBits = originalSha256Bytes.length * 8;
    const sha256Percent = ((sha256DiffBits / sha256TotalBits) * 100).toFixed(2);

    results.push("--- Результати ---\n");
    results.push("RSAtoy:\n");
    results.push(
      `  Відмінних бітів: ${rsaToyDiffBits} з ${rsaToyTotalBits} (${rsaToyPercent}%)\n`
    );
    results.push(
      `  Відмінних байтів: ${rsaToyDiffBytes} з ${originalRsaToyBytes.length}\n\n`
    );

    results.push("SHA-256:\n");
    results.push(
      `  Відмінних бітів: ${sha256DiffBits} з ${sha256TotalBits} (${sha256Percent}%)\n`
    );
    results.push(
      `  Відмінних байтів: ${sha256DiffBytes} з ${originalSha256Bytes.length}\n`
    );

    document.getElementById("avalancheResults").value = results.join("");
    showStatus("Avalanche тест завершено!", "success");
  } catch (error) {
    console.error("Error in avalanche test:", error);
    showStatus("Помилка Avalanche тесту: " + error.message, "error");
    document.getElementById("avalancheResults").value =
      "Помилка: " + error.message;
  }
}

async function runCollisionTest() {
  try {
    const originalData = await getInputData();
    if (originalData.length === 0) {
      throw new Error("Вхідні дані порожні");
    }

    const attempts =
      parseInt(document.getElementById("collisionAttempts").value) || 5000;

    showStatus(`Пошук колізій (до ${attempts} спроб)...`, "info");
    const results = [];
    results.push("=== Collision Test (RSAtoy) ===\n");
    results.push(`Вхідні дані: ${originalData.length} байт\n`);
    results.push(`Кількість спроб: ${attempts}\n\n`);

    // Обчислюємо оригінальний хеш
    const originalHash = await computeRsaToyHash(originalData);
    results.push(`Оригінальний хеш: ${originalHash}\n\n`);

    let collisionFound = false;
    let collisionIteration = -1;
    let collisionData = null;
    let collisionHash = null;

    const startTime = performance.now();

    for (let i = 0; i < attempts; i++) {
      // Створюємо копію з випадковими змінами (1-3 байти)
      const modified = new Uint8Array(originalData);
      const numChanges = Math.floor(Math.random() * 3) + 1; // 1-3 зміни

      for (let j = 0; j < numChanges; j++) {
        const byteIndex = Math.floor(Math.random() * modified.length);
        modified[byteIndex] = Math.floor(Math.random() * 256);
      }

      // Обчислюємо хеш
      const hash = await computeRsaToyHash(modified);

      if (hash === originalHash) {
        collisionFound = true;
        collisionIteration = i + 1;
        collisionData = modified;
        collisionHash = hash;
        break;
      }

      // Оновлюємо статус кожні 100 спроб
      if ((i + 1) % 100 === 0) {
        showStatus(`Перевірено ${i + 1} / ${attempts} спроб...`, "info");
      }
    }

    const endTime = performance.now();
    const elapsed = ((endTime - startTime) / 1000).toFixed(2);

    results.push(`Час виконання: ${elapsed} секунд\n`);
    results.push(
      `Виконано хешувань: ${collisionFound ? collisionIteration : attempts}\n\n`
    );

    if (collisionFound) {
      results.push("✓ КОЛІЗІЮ ЗНАЙДЕНО!\n");
      results.push(`Ітерація: ${collisionIteration}\n`);
      results.push(`Хеш колізії: ${collisionHash}\n`);
      results.push(`Дані колізії (hex): ${bytesToHex(collisionData)}\n`);
    } else {
      results.push("✗ Колізія не знайдена\n");
      results.push(`За ${attempts} спроб колізії не виявлено.\n`);
    }

    document.getElementById("collisionResults").value = results.join("");
    showStatus(
      collisionFound ? "Колізію знайдено!" : "Колізія не знайдена",
      collisionFound ? "success" : "info"
    );
  } catch (error) {
    console.error("Error in collision test:", error);
    showStatus("Помилка тесту колізій: " + error.message, "error");
    document.getElementById("collisionResults").value =
      "Помилка: " + error.message;
  }
}

async function runPerformanceTest() {
  try {
    showStatus("Виконання Performance тесту...", "info");
    const results = [];
    results.push("=== Performance Test ===\n\n");

    const sizes = [
      { name: "1 КБ", bytes: 1024 },
      { name: "100 КБ", bytes: 100 * 1024 },
      { name: "1 МБ", bytes: 1024 * 1024 },
    ];

    for (const size of sizes) {
      results.push(`--- ${size.name} (${size.bytes} байт) ---\n`);

      // Генеруємо випадкові дані
     const data = new Uint8Array(size.bytes);
     fillRandomBytes(data);

      // Тест RSAtoy
      const rsaToyStart = performance.now();
      await computeRsaToyHash(data);
      const rsaToyEnd = performance.now();
      const rsaToyTime = (rsaToyEnd - rsaToyStart).toFixed(2);

      // Тест SHA-256
      const sha256Start = performance.now();
      await computeSha256(data);
      const sha256End = performance.now();
      const sha256Time = (sha256End - sha256Start).toFixed(2);

      const ratio = (parseFloat(rsaToyTime) / parseFloat(sha256Time)).toFixed(
        2
      );

      results.push(`RSAtoy:    ${rsaToyTime} мс\n`);
      results.push(`SHA-256:   ${sha256Time} мс\n`);
      results.push(`Співвідношення: RSAtoy в ${ratio}x повільніше\n\n`);
    }

    document.getElementById("performanceResults").value = results.join("");
    showStatus("Performance тест завершено!", "success");
  } catch (error) {
    console.error("Error in performance test:", error);
    showStatus("Помилка Performance тесту: " + error.message, "error");
    document.getElementById("performanceResults").value =
      "Помилка: " + error.message;
  }
}

// ==================== Утиліти UI ====================

function showStatus(message, type = "info") {
  const statusEl = document.getElementById("status");
  statusEl.textContent = message;
  statusEl.className = "status " + type;

  if (type === "success" || type === "error") {
    setTimeout(() => {
      statusEl.textContent = "";
      statusEl.className = "status";
    }, 5000);
  }
}

// ==================== Ініціалізація ====================

document.addEventListener("DOMContentLoaded", () => {
  // Генерація ключів
  document
    .getElementById("btnGenerateKey")
    .addEventListener("click", generateRsaKey);

  // Обчислення хешів
  document
    .getElementById("btnComputeRsaToy")
    .addEventListener("click", handleComputeRsaToy);
  document
    .getElementById("btnComputeSha256")
    .addEventListener("click", handleComputeSha256);
  document
    .getElementById("btnComputeBoth")
    .addEventListener("click", handleComputeBoth);

  // Тести
  document
    .getElementById("btnAvalanche")
    .addEventListener("click", runAvalancheTest);
  document
    .getElementById("btnCollision")
    .addEventListener("click", runCollisionTest);
  document
    .getElementById("btnPerformance")
    .addEventListener("click", runPerformanceTest);

  
});
