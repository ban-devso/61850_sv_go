// Реактивное хранилище ручного назначения каналов (localStorage по svID,
// src MAC и числу каналов, см. channels.ts): смена назначения сразу
// перерисовывает осциллограмму, векторы и сравнение.

import { assignKey, loadAssign, saveAssign, type Role } from "./channels";

class Assignments {
  private map = $state<Record<string, Role[] | null>>({});

  /** Роли каналов потока; null — не назначены. */
  get(svid: string, src: string, n: number): Role[] | null {
    const k = assignKey(svid, src, n);
    if (k in this.map) return this.map[k];
    return loadAssign(svid, src, n);
  }

  set(svid: string, src: string, roles: Role[]): void {
    saveAssign(svid, src, roles);
    this.map = { ...this.map, [assignKey(svid, src, roles.length)]: roles };
  }
}

export const assignments = new Assignments();
