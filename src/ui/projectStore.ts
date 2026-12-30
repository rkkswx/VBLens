// IndexedDB persistence adapter for VBLens analysis snapshots (keyed by binary SHA-256).
// Safely degrades to no-op when IndexedDB is unavailable (e.g., private browsing).

import { migrateSnapshot, type AnalysisProjectSnapshot } from '../core/database/schema';

const DB_NAME = 'vblens_projects';
const STORE_NAME = 'snapshots';

function openDb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE_NAME)) {
        req.result.createObjectStore(STORE_NAME);
      }
    };
    req.onsuccess = () => res(req.result);
    req.onerror = () => rej(req.error);
  });
}

export async function saveProjectSnapshot(snapshot: AnalysisProjectSnapshot): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((res, rej) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).put(snapshot, snapshot.binary.sha256.toLowerCase());
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } catch { /* ignore when storage is unavailable */ }
}

export async function loadProjectSnapshot(sha256: string): Promise<AnalysisProjectSnapshot | undefined> {
  try {
    const db = await openDb();
    const raw = await new Promise<unknown>((res, rej) => {
      const tx = db.transaction(STORE_NAME, 'readonly');
      const req = tx.objectStore(STORE_NAME).get(sha256.toLowerCase());
      req.onsuccess = () => res(req.result);
      req.onerror = () => rej(req.error);
    });
    return raw ? migrateSnapshot(raw) : undefined;
  } catch {
    return undefined;
  }
}

export async function listSavedProjects(): Promise<AnalysisProjectSnapshot[]> {
  try {
    const db = await openDb();
    return await new Promise<AnalysisProjectSnapshot[]>((res, rej) => {
      const out: AnalysisProjectSnapshot[] = [];
      const tx = db.transaction(STORE_NAME, 'readonly');
      const curReq = tx.objectStore(STORE_NAME).openCursor();
      curReq.onsuccess = () => {
        const cur = curReq.result;
        if (cur) {
          try { out.push(migrateSnapshot(cur.value)); } catch { /* skip corrupt */ }
          cur.continue();
        } else {
          out.sort((a, b) => b.savedAt.localeCompare(a.savedAt));
          res(out);
        }
      };
      curReq.onerror = () => rej(curReq.error);
    });
  } catch {
    return [];
  }
}

export async function deleteSavedProject(sha256: string): Promise<void> {
  try {
    const db = await openDb();
    await new Promise<void>((res, rej) => {
      const tx = db.transaction(STORE_NAME, 'readwrite');
      tx.objectStore(STORE_NAME).delete(sha256.toLowerCase());
      tx.oncomplete = () => res();
      tx.onerror = () => rej(tx.error);
    });
  } catch { /* ignore */ }
}
