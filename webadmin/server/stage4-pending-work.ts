export function createStage4PendingWork() {
  const pending = new Set<Promise<unknown>>();
  const track = (task: Promise<unknown>) => {
    pending.add(task);
    const remove = () => { pending.delete(task); };
    void task.then(remove, remove);
  };
  const drain = async (graceMs: number) => {
    if (!pending.size) return true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<false>(resolve => { timer = setTimeout(() => resolve(false), graceMs); });
    try {
      while (pending.size) {
        const settled = Promise.allSettled(pending).then(() => true);
        if (!await Promise.race([settled, deadline])) return false;
      }
      return true;
    } finally { clearTimeout(timer); }
  };
  return { track, drain };
}
