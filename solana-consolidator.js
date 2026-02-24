const mutedStderrPatterns = [
  /bigint:\s*Failed to load bindings/i,
  /\[DEP0040\]\s*DeprecationWarning:\s*The `punycode` module is deprecated/i,
  /\(Use `node --trace-deprecation .*`\s*to show where the warning was created\)/i
];

const originalStderrWrite = process.stderr.write.bind(process.stderr);
process.stderr.write = (chunk, encoding, callback) => {
  const text = Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
  if (mutedStderrPatterns.some((re) => re.test(text.trim()))) {
    if (typeof callback === "function") callback();
    return true;
  }
  return originalStderrWrite(chunk, encoding, callback);
};

const fs = require("fs");
const path = require("path");
const bip39 = require("bip39");
const bs58Module = require("bs58");
const readline = require("readline/promises");
const { stdin: input, stdout: output } = require("process");
const { derivePath } = require("ed25519-hd-key");
const {
  Connection,
  Keypair,
  PublicKey,
  Transaction,
  SystemProgram,
  clusterApiUrl
} = require("@solana/web3.js");
const {
  TOKEN_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  ASSOCIATED_TOKEN_PROGRAM_ID,
  getAssociatedTokenAddressSync,
  createAssociatedTokenAccountIdempotentInstruction,
  createTransferCheckedInstruction,
  createCloseAccountInstruction,
  getAccount,
  getMint
} = require("@solana/spl-token");
const { showBanner, printSimpleTable } = require("./core/ui");

const DEFAULT_CONFIG = {
  rpcUrl: "mainnet-beta",
  usdcMint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
  mainWalletFile: "main.txt",
  sourceWalletsFile: "tuyul.txt",
  hdPath: "m/44'/501'/0'/0'",
  retryMaxAttempts: 7,
  retryBaseDelayMs: 800,
  interactive: true,
  confirmTimeoutMs: 120000,
  confirmPollIntervalMs: 1500
};

function loadJson(filePath) {
  if (!fs.existsSync(filePath)) return {};
  return JSON.parse(fs.readFileSync(filePath, "utf8"));
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRateLimitError(err) {
  const msg = String(err && err.message ? err.message : err || "");
  return msg.includes("429") || msg.toLowerCase().includes("too many requests");
}

async function withRetry(fn, label, config) {
  const maxAttempts = Number(config.retryMaxAttempts || DEFAULT_CONFIG.retryMaxAttempts);
  const baseDelay = Number(config.retryBaseDelayMs || DEFAULT_CONFIG.retryBaseDelayMs);

  let attempt = 0;
  // eslint-disable-next-line no-constant-condition
  while (true) {
    attempt += 1;
    try {
      return await fn();
    } catch (err) {
      if (!isRateLimitError(err) || attempt >= maxAttempts) {
        throw err;
      }
      const delay = baseDelay * 2 ** (attempt - 1);
      simpleLog(`retry ${label} | delay=${delay}ms | attempt=${attempt}/${maxAttempts}`);
      await sleep(delay);
    }
  }
}

function normalizeRpcUrl(input) {
  if (!input) return clusterApiUrl("mainnet-beta");
  const low = String(input).toLowerCase();
  if (low === "mainnet" || low === "mainnet-beta") return clusterApiUrl("mainnet-beta");
  if (low === "devnet") return clusterApiUrl("devnet");
  if (low === "testnet") return clusterApiUrl("testnet");
  return String(input);
}

function readLinesWithNumbers(filePath) {
  if (!fs.existsSync(filePath)) {
    throw new Error(`File tidak ditemukan: ${filePath}`);
  }

  const rows = fs.readFileSync(filePath, "utf8").split(/\r?\n/);
  const out = [];
  for (let i = 0; i < rows.length; i += 1) {
    const trimmed = String(rows[i]).trim();
    if (trimmed.length === 0) continue;
    if (trimmed.startsWith("#")) continue;
    out.push({ text: trimmed, lineNumber: i + 1 });
  }
  return out;
}

function keypairFromMnemonic(mnemonic, hdPath) {
  if (!bip39.validateMnemonic(mnemonic)) {
    throw new Error("Mnemonic tidak valid");
  }

  const seed = bip39.mnemonicToSeedSync(mnemonic);
  const { key } = derivePath(hdPath, seed.toString("hex"));
  return Keypair.fromSeed(key);
}

function formatLineContext(ctx) {
  if (!ctx) return "";
  const file = ctx.filePath ? ` file=${ctx.filePath}` : "";
  const line = Number.isInteger(ctx.lineNumber) ? ` line=${ctx.lineNumber}` : "";
  return `${file}${line}`;
}

function validateBase58(value, ctx) {
  const base58Re = /^[1-9A-HJ-NP-Za-km-z]+$/;
  if (!base58Re.test(value)) {
    const badChar = value.split("").find((ch) => !base58Re.test(ch));
    const detail = badChar ? ` (invalid char: "${badChar}")` : "";
    throw new Error(`Non-base58 character${detail}${formatLineContext(ctx)}`);
  }
}

function keypairFromPrivateKey(input, ctx) {
  const value = String(input).trim();
  const bs58 = bs58Module.decode ? bs58Module : bs58Module.default;

  if (!bs58 || typeof bs58.decode !== "function") {
    throw new Error("Library bs58 tidak tersedia");
  }

  if (value.startsWith("[")) {
    let arr;
    try {
      arr = JSON.parse(value);
    } catch (err) {
      throw new Error(`Format array private key tidak valid${formatLineContext(ctx)}: ${err.message}`);
    }
    if (!Array.isArray(arr)) throw new Error("Format array private key tidak valid");
    const secret = Uint8Array.from(arr);
    if (secret.length === 64) return Keypair.fromSecretKey(secret);
    if (secret.length === 32) return Keypair.fromSeed(secret);
    throw new Error("Panjang array private key harus 32 atau 64");
  }

  validateBase58(value, ctx);
  const decoded = bs58.decode(value);
  if (decoded.length === 64) return Keypair.fromSecretKey(decoded);
  if (decoded.length === 32) return Keypair.fromSeed(decoded);
  throw new Error("Panjang private key base58 harus 32 atau 64 byte");
}

function keypairFromLine(line, hdPath, ctx) {
  const normalized = String(line).trim().replace(/\s+/g, " ");
  if (normalized.length === 0) return null;
  const wordCount = normalized.split(" ").filter(Boolean).length;

  if (bip39.validateMnemonic(normalized)) {
    return keypairFromMnemonic(normalized, hdPath);
  }

  if (wordCount > 1) {
    throw new Error(`Mnemonic tidak valid${formatLineContext(ctx)}`);
  }

  return keypairFromPrivateKey(normalized, ctx);
}

function loadMainWalletFromFile(filePath, hdPath) {
  const rows = readLinesWithNumbers(filePath);
  if (rows.length === 0) {
    throw new Error(`File wallet utama kosong: ${filePath}`);
  }

  const first = rows[0];
  const kp = keypairFromLine(first.text, hdPath, { filePath, lineNumber: first.lineNumber });
  if (!kp) throw new Error(`File wallet utama kosong: ${filePath}`);
  return kp;
}

function loadSourceWalletsFromFile(filePath, hdPath, mainWallet) {
  const rows = readLinesWithNumbers(filePath);
  if (rows.length === 0) {
    throw new Error(`File wallet sumber kosong: ${filePath}`);
  }

  const out = [];
  const seen = new Set([mainWallet.publicKey.toBase58()]);

  for (const row of rows) {
    const kp = keypairFromLine(row.text, hdPath, { filePath, lineNumber: row.lineNumber });
    if (!kp) continue;
    const addr = kp.publicKey.toBase58();
    if (seen.has(addr)) continue;
    seen.add(addr);
    out.push(kp);
  }

  if (out.length === 0) {
    throw new Error("Tidak ada wallet sumber valid setelah dedup");
  }

  return out;
}

function formatSol(lamports) {
  return `${(Number(lamports) / 1e9).toFixed(9)} SOL`;
}

function formatUsdc(rawAmount, decimals) {
  const base = 10n ** BigInt(decimals);
  const whole = rawAmount / base;
  const frac = rawAmount % base;
  const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
  return fracStr.length > 0 ? `${whole.toString()}.${fracStr} USDC` : `${whole.toString()} USDC`;
}

function formatCombinedBalance(solLamports, usdcRaw, usdcDecimals) {
  return `${formatSol(solLamports)} | ${formatUsdc(usdcRaw, usdcDecimals)}`;
}

function nowTime() {
  const d = new Date();
  return d.toISOString().slice(11, 23);
}

function simpleLog(line, index) {
  const useColor = Boolean(process.stdout?.isTTY) && process.env.NO_COLOR !== "1";
  const ts = `[${nowTime()}]`;
  const tsOut = useColor ? `\x1b[33m${ts}\x1b[0m` : ts;
  const prefix = Number.isInteger(index) ? `${index}. ` : "";
  console.log(`${prefix}${tsOut} ${line}`);
}

function logResult(menu, details) {
  const lines = Array.isArray(details) ? details : [String(details)];
  console.log(`RESULT ${menu}`);
  for (const line of lines) {
    console.log(line);
  }
}

async function renderStartup(config, mainWallet, sourceWallets, connection, usdcMint, tokenProgramId, mintInfo) {
  showBanner();

  const mainSol = await withRetry(
    () => connection.getBalance(mainWallet.publicKey, "confirmed"),
    `Read SOL ${mainWallet.publicKey.toBase58()}`,
    config
  );
  const mainUsdc = await getUsdcBalanceRaw(connection, mainWallet, usdcMint, tokenProgramId, config);

  let sourceSolTotal = 0;
  let sourceUsdcTotal = 0n;
  for (const wallet of sourceWallets) {
    const [solLamports, usdcRaw] = await Promise.all([
      withRetry(() => connection.getBalance(wallet.publicKey, "confirmed"), `Read SOL ${wallet.publicKey.toBase58()}`, config),
      getUsdcBalanceRaw(connection, wallet, usdcMint, tokenProgramId, config)
    ]);
    sourceSolTotal += solLamports;
    sourceUsdcTotal += usdcRaw;
  }

  printSimpleTable(
    ["No", "Account", "Balance"],
    [
      ["1", "Main Accounts", formatCombinedBalance(mainSol, mainUsdc, mintInfo.decimals)],
      ["2", "Total Accounts", formatCombinedBalance(sourceSolTotal, sourceUsdcTotal, mintInfo.decimals)]
    ]
  );
}

function renderMenu() {
  printSimpleTable(
    ["No", "Menu"],
    [
      ["1", "Cek saldo SOL + USDC"],
      ["2", "Cek saldo rent claim"],
      ["3", "Transfer saldo ke wallet utama - USDC"],
      ["4", "Transfer saldo ke wallet utama - SOL"],
      ["5", "Transfer saldo ke wallet utama - ALL"],
      ["6", "Claim rent SOL"],
      ["0", "Keluar"]
    ]
  );
}

async function sendTx(connection, instructions, signers, feePayer, label, config) {
  if (instructions.length === 0) return null;

  const sig = await withRetry(async () => {
    const { blockhash, lastValidBlockHeight } = await connection.getLatestBlockhash("confirmed");
    const tx = new Transaction({
      feePayer: feePayer.publicKey,
      blockhash,
      lastValidBlockHeight
    }).add(...instructions);

    return connection.sendTransaction(tx, signers, {
      skipPreflight: false
    });
  }, label, config);

  await confirmSignatureByPolling(connection, sig, label, config);
  return sig;
}

async function confirmSignatureByPolling(connection, signature, label, config) {
  const timeoutMs = Number(config.confirmTimeoutMs || DEFAULT_CONFIG.confirmTimeoutMs);
  const pollMs = Number(config.confirmPollIntervalMs || DEFAULT_CONFIG.confirmPollIntervalMs);
  const start = Date.now();

  while (Date.now() - start < timeoutMs) {
    const result = await withRetry(
      () => connection.getSignatureStatuses([signature]),
      `Confirm ${label}`,
      config
    );

    const status = result && result.value ? result.value[0] : null;
    if (status) {
      if (status.err) {
        throw new Error(`Transaksi gagal: ${JSON.stringify(status.err)}`);
      }

      if (status.confirmationStatus === "confirmed" || status.confirmationStatus === "finalized") {
        return;
      }
    }

    await sleep(pollMs);
  }

  throw new Error(`Timeout konfirmasi tx: ${signature}`);
}

async function transferUsdcToMain(connection, source, mainWallet, usdcMint, mintInfo, tokenProgramId, config) {
  const sourceAta = getAssociatedTokenAddressSync(
    usdcMint,
    source.publicKey,
    false,
    tokenProgramId,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );
  const mainAta = getAssociatedTokenAddressSync(
    usdcMint,
    mainWallet.publicKey,
    false,
    tokenProgramId,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );

  let sourceAmount = 0n;
  try {
    const sourceAcc = await withRetry(
      () => getAccount(connection, sourceAta, "confirmed", tokenProgramId),
      `Read USDC ${source.publicKey.toBase58()}`,
      config
    );
    sourceAmount = BigInt(sourceAcc.amount.toString());
  } catch (_) {
    return 0n;
  }

  if (sourceAmount <= 0n) return 0n;

  const ixs = [
    createAssociatedTokenAccountIdempotentInstruction(
      mainWallet.publicKey,
      mainAta,
      mainWallet.publicKey,
      usdcMint,
      tokenProgramId,
      ASSOCIATED_TOKEN_PROGRAM_ID
    ),
    createTransferCheckedInstruction(
      sourceAta,
      usdcMint,
      mainAta,
      source.publicKey,
      sourceAmount,
      mintInfo.decimals,
      [],
      tokenProgramId
    )
  ];

  await sendTx(
    connection,
    ixs,
    [mainWallet, source],
    mainWallet,
    `Transfer USDC ${source.publicKey.toBase58()}`,
    config
  );

  return sourceAmount;
}

async function closeEmptyTokenAccounts(connection, source, mainWallet, config) {
  const allTokenAccounts = [
    ...(await withRetry(
      () => connection.getParsedTokenAccountsByOwner(source.publicKey, { programId: TOKEN_PROGRAM_ID }, "confirmed"),
      `Scan token accounts (spl) ${source.publicKey.toBase58()}`,
      config
    )).value
      .map((v) => ({ programId: TOKEN_PROGRAM_ID, parsed: v.account.data.parsed, pubkey: v.pubkey })),
    ...(await withRetry(
      () => connection.getParsedTokenAccountsByOwner(source.publicKey, { programId: TOKEN_2022_PROGRAM_ID }, "confirmed"),
      `Scan token accounts (2022) ${source.publicKey.toBase58()}`,
      config
    )).value
      .map((v) => ({ programId: TOKEN_2022_PROGRAM_ID, parsed: v.account.data.parsed, pubkey: v.pubkey }))
  ];

  let claimedCount = 0;

  for (const item of allTokenAccounts) {
    const info = item.parsed.info;
    const amount = BigInt(info.tokenAmount.amount);
    const state = info.state;
    const tokenAddress = item.pubkey.toBase58();

    if (state !== "initialized") {
      console.log(`[SKIP] Close ${tokenAddress}: state=${state}`);
      continue;
    }

    if (amount !== 0n) {
      continue;
    }

    const closeIx = createCloseAccountInstruction(
      item.pubkey,
      mainWallet.publicKey,
      source.publicKey,
      [],
      item.programId
    );

    try {
      await sendTx(
        connection,
        [closeIx],
        [mainWallet, source],
        mainWallet,
        `Claim rent ${tokenAddress}`,
        config
      );
      claimedCount += 1;
    } catch (err) {
      console.error(`[ERR] Close ${tokenAddress}: ${err.message}`);
    }
  }

  return claimedCount;
}

async function transferAllSolToMain(connection, source, mainWallet, config) {
  const sourceBalance = await withRetry(
    () => connection.getBalance(source.publicKey, "confirmed"),
    `Read SOL ${source.publicKey.toBase58()}`,
    config
  );
  if (sourceBalance <= 0) return 0;

  const transferIx = SystemProgram.transfer({
    fromPubkey: source.publicKey,
    toPubkey: mainWallet.publicKey,
    lamports: sourceBalance
  });

  try {
    await sendTx(
      connection,
      [transferIx],
      [mainWallet, source],
      mainWallet,
      `Transfer SOL ${source.publicKey.toBase58()}`,
      config
    );
    return sourceBalance;
  } catch (err) {
    console.error(`[ERR] Transfer SOL ${source.publicKey.toBase58()}: ${err.message}`);
    return 0;
  }
}

async function getUsdcBalanceRaw(connection, owner, usdcMint, tokenProgramId, config) {
  const ownerPk = owner.publicKey || owner;
  const ownerStr = ownerPk.toBase58();
  const ata = getAssociatedTokenAddressSync(
    usdcMint,
    ownerPk,
    false,
    tokenProgramId,
    ASSOCIATED_TOKEN_PROGRAM_ID
  );

  try {
    const acc = await withRetry(
      () => getAccount(connection, ata, "confirmed", tokenProgramId),
      `Read USDC ${ownerStr}`,
      config
    );
    return BigInt(acc.amount.toString());
  } catch (_) {
    return 0n;
  }
}

async function getClaimableRent(connection, owner, config) {
  const ownerPk = owner.publicKey || owner;
  const ownerStr = ownerPk.toBase58();
  const allTokenAccounts = [
    ...(await withRetry(
      () => connection.getParsedTokenAccountsByOwner(ownerPk, { programId: TOKEN_PROGRAM_ID }, "confirmed"),
      `Scan claimable (spl) ${ownerStr}`,
      config
    )).value,
    ...(await withRetry(
      () => connection.getParsedTokenAccountsByOwner(ownerPk, { programId: TOKEN_2022_PROGRAM_ID }, "confirmed"),
      `Scan claimable (2022) ${ownerStr}`,
      config
    )).value
  ];

  let claimableLamports = 0;
  let closableCount = 0;
  for (const item of allTokenAccounts) {
    const info = item.account.data.parsed.info;
    const state = info.state;
    const amount = BigInt(info.tokenAmount.amount);
    if (state === "initialized" && amount === 0n) {
      closableCount += 1;
      claimableLamports += Number(item.account.lamports || 0);
    }
  }

  return { claimableLamports, closableCount };
}

async function actionCheckBalances(ctx) {
  let ok = 0;
  let fail = 0;
  let totalSolLamports = 0;
  let totalUsdcRaw = 0n;

  for (let i = 0; i < ctx.sourceWallets.length; i += 1) {
    const w = ctx.sourceWallets[i];
    const address = w.publicKey.toBase58();
    try {
      const [solLamports, usdcRaw] = await Promise.all([
        withRetry(() => ctx.connection.getBalance(w.publicKey, "confirmed"), `Read SOL ${address}`, ctx.config),
        getUsdcBalanceRaw(ctx.connection, w, ctx.usdcMint, ctx.tokenProgramId, ctx.config)
      ]);
      simpleLog(
        `${address} | sol=${formatSol(solLamports)} | usdc=${formatUsdc(usdcRaw, ctx.mintInfo.decimals)}`,
        i + 1
      );
      ok += 1;
      totalSolLamports += solLamports;
      totalUsdcRaw += usdcRaw;
    } catch (err) {
      simpleLog(`${address} | error=${err.message}`, i + 1);
      fail += 1;
    }
  }

  logResult(
    "CHECK_BALANCE",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${ok} fail=${fail}`,
      `total_sol=${formatSol(totalSolLamports)}`,
      `total_usdc=${formatUsdc(totalUsdcRaw, ctx.mintInfo.decimals)}`
    ]
  );

  return { ok, fail, totalSolLamports, totalUsdcRaw };
}

async function actionCheckClaimable(ctx) {
  let ok = 0;
  let fail = 0;
  let totalClosable = 0;
  let totalClaimableLamports = 0;

  for (let i = 0; i < ctx.sourceWallets.length; i += 1) {
    const w = ctx.sourceWallets[i];
    const address = w.publicKey.toBase58();
    try {
      const info = await getClaimableRent(ctx.connection, w, ctx.config);
      simpleLog(
        `${address} | closable=${info.closableCount} | claimable=${formatSol(info.claimableLamports)}`,
        i + 1
      );
      ok += 1;
      totalClosable += info.closableCount;
      totalClaimableLamports += info.claimableLamports;
    } catch (err) {
      simpleLog(`${address} | error=${err.message}`, i + 1);
      fail += 1;
    }
  }

  logResult(
    "CHECK_CLAIMABLE",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${ok} fail=${fail}`,
      `total_closable=${totalClosable} total_claimable=${formatSol(totalClaimableLamports)}`
    ]
  );

  return { ok, fail, totalClosable, totalClaimableLamports };
}

async function actionTransferUsdc(ctx) {
  let ok = 0;
  let fail = 0;
  let totalMovedRaw = 0n;

  for (let i = 0; i < ctx.sourceWallets.length; i += 1) {
    const w = ctx.sourceWallets[i];
    try {
      const moved = await transferUsdcToMain(
        ctx.connection,
        w,
        ctx.mainWallet,
        ctx.usdcMint,
        ctx.mintInfo,
        ctx.tokenProgramId,
        ctx.config
      );
      simpleLog(`${w.publicKey.toBase58()} | transfer_usdc=${formatUsdc(moved, ctx.mintInfo.decimals)}`, i + 1);
      ok += 1;
      totalMovedRaw += moved;
      await sleep(300);
    } catch (err) {
      simpleLog(`${w.publicKey.toBase58()} | error=${err.message}`, i + 1);
      fail += 1;
    }
  }

  logResult(
    "TRANSFER_USDC",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${ok} fail=${fail}`,
      `moved_total=${formatUsdc(totalMovedRaw, ctx.mintInfo.decimals)}`
    ]
  );

  return { ok, fail, totalMovedRaw };
}

async function actionTransferSol(ctx) {
  let ok = 0;
  let fail = 0;
  let totalMovedLamports = 0;

  for (let i = 0; i < ctx.sourceWallets.length; i += 1) {
    const w = ctx.sourceWallets[i];
    try {
      const movedLamports = await transferAllSolToMain(ctx.connection, w, ctx.mainWallet, ctx.config);
      simpleLog(`${w.publicKey.toBase58()} | transfer_sol=${formatSol(movedLamports)}`, i + 1);
      ok += 1;
      totalMovedLamports += movedLamports;
      await sleep(300);
    } catch (err) {
      simpleLog(`${w.publicKey.toBase58()} | error=${err.message}`, i + 1);
      fail += 1;
    }
  }

  logResult(
    "TRANSFER_SOL",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${ok} fail=${fail}`,
      `moved_total=${formatSol(totalMovedLamports)}`
    ]
  );

  return { ok, fail, totalMovedLamports };
}

async function actionTransferAll(ctx) {
  const usdcResult = await actionTransferUsdc(ctx);
  const solResult = await actionTransferSol(ctx);
  const totalSuccess = usdcResult.ok + solResult.ok;
  const totalFail = usdcResult.fail + solResult.fail;

  logResult(
    "TRANSFER_ALL",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${totalSuccess} fail=${totalFail}`,
      `usdc_success=${usdcResult.ok} usdc_fail=${usdcResult.fail}`,
      `sol_success=${solResult.ok} sol_fail=${solResult.fail}`,
      `usdc=${formatUsdc(usdcResult.totalMovedRaw, ctx.mintInfo.decimals)}`,
      `sol=${formatSol(solResult.totalMovedLamports)}`
    ]
  );

  return { usdcResult, solResult };
}

async function actionClaimRent(ctx) {
  let ok = 0;
  let fail = 0;
  let totalClosed = 0;

  for (let i = 0; i < ctx.sourceWallets.length; i += 1) {
    const w = ctx.sourceWallets[i];
    try {
      const claimed = await closeEmptyTokenAccounts(ctx.connection, w, ctx.mainWallet, ctx.config);
      simpleLog(`${w.publicKey.toBase58()} | claim_rent_closed=${claimed}`, i + 1);
      ok += 1;
      totalClosed += claimed;
      await sleep(300);
    } catch (err) {
      simpleLog(`${w.publicKey.toBase58()} | error=${err.message}`, i + 1);
      fail += 1;
    }
  }

  logResult(
    "CLAIM_RENT",
    [
      `total account = ${ctx.sourceWallets.length}`,
      `success=${ok} fail=${fail}`,
      `closed_total=${totalClosed}`
    ]
  );

  return { ok, fail, totalClosed };
}

async function runInteractiveMenu(ctx) {
  const rl = readline.createInterface({ input, output });
  try {
    // eslint-disable-next-line no-constant-condition
    while (true) {
      renderMenu();

      const choice = (await rl.question("Pilih menu: ")).trim();

      if (choice === "0") break;
      if (choice === "1") await actionCheckBalances(ctx);
      else if (choice === "2") await actionCheckClaimable(ctx);
      else if (choice === "3") await actionTransferUsdc(ctx);
      else if (choice === "4") await actionTransferSol(ctx);
      else if (choice === "5") await actionTransferAll(ctx);
      else if (choice === "6") await actionClaimRent(ctx);
      else simpleLog(`menu invalid: ${choice}`);
    }
  } finally {
    rl.close();
  }
}

async function main() {
  const configPath = process.argv[2]
    ? path.resolve(process.cwd(), process.argv[2])
    : path.resolve(process.cwd(), "config.json");
  const fileConfig = loadJson(configPath);
  const config = { ...DEFAULT_CONFIG, ...fileConfig };

  const rpcUrl = normalizeRpcUrl(config.rpcUrl);
  const usdcMint = new PublicKey(config.usdcMint);
  const hdPath = String(config.hdPath || DEFAULT_CONFIG.hdPath);
  const mainWalletFile = path.resolve(process.cwd(), config.mainWalletFile);
  const sourceWalletsFile = path.resolve(process.cwd(), config.sourceWalletsFile);

  const mainWallet = loadMainWalletFromFile(mainWalletFile, hdPath);
  const sourceWallets = loadSourceWalletsFromFile(sourceWalletsFile, hdPath, mainWallet);
  const connection = new Connection(rpcUrl, "confirmed");

  const mintAccountInfo = await withRetry(
    () => connection.getAccountInfo(usdcMint),
    "Read mint account",
    config
  );
  if (!mintAccountInfo) throw new Error("USDC mint tidak ditemukan");
  const tokenProgramId = mintAccountInfo.owner;
  const mintInfo = await withRetry(
    () => getMint(connection, usdcMint, "confirmed", tokenProgramId),
    "Read mint info",
    config
  );

  await renderStartup(config, mainWallet, sourceWallets, connection, usdcMint, tokenProgramId, mintInfo);
  const context = {
    config,
    connection,
    mainWallet,
    sourceWallets,
    usdcMint,
    tokenProgramId,
    mintInfo
  };

  if (config.interactive === false) {
    await actionTransferUsdc(context);
    await actionClaimRent(context);
    await actionTransferSol(context);
  } else {
    await runInteractiveMenu(context);
  }

  simpleLog("selesai");
}

main().catch((err) => {
  console.error(`Fatal: ${err.message}`);
  process.exit(1);
});
