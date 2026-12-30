import { useMemo } from 'react';
import { Modal, Typography } from 'antd';
import { formatKeys, type ShortcutBinding } from '@/hooks/useConsoleShortcuts';

export interface ShortcutsModalProps {
  open: boolean;
  onClose: () => void;
  /** 直接复用外壳的绑定：帮助面板与真实生效的键位同源，不会不一致 */
  bindings: ShortcutBinding[];
}

/**
 * 快捷键帮助面板（`?`）。
 *
 * <p>它不自己声明一份键位表，而是把 {@link ShortcutBinding} 原样列出来。
 * 单独维护一份键位表会与实际绑定不一致。</p>
 */
export function ShortcutsModal({ open, onClose, bindings }: ShortcutsModalProps) {
  const groups = useMemo(() => {
    const ordered: { title: string; items: ShortcutBinding[] }[] = [];
    bindings.forEach((binding) => {
      const title = binding.group ?? '其他';
      const found = ordered.find((item) => item.title === title);
      if (found) {
        found.items.push(binding);
      } else {
        ordered.push({ title, items: [binding] });
      }
    });
    return ordered;
  }, [bindings]);

  return (
    <Modal open={open} onCancel={onClose} title="键盘快捷键" footer={null} width={520} destroyOnHidden>
      {groups.map((group) => (
        <section key={group.title} style={{ marginBottom: 16 }}>
          <div className="nx-shortcuts-heading">{group.title}</div>
          {group.items.map((binding) => (
            <div key={`${binding.group ?? ''}:${binding.keys}`} className="nx-shortcuts-row">
              <span>{binding.label}</span>
              <kbd className="nx-kbd">{formatKeys(binding.keys)}</kbd>
            </div>
          ))}
        </section>
      ))}
      <Typography.Paragraph type="secondary" style={{ fontSize: 12, marginBottom: 0 }}>
        单键快捷键在输入框里自动让路：只有不带 Ctrl / ⌘ 的那几个会看焦点，
        所以在搜索框、口令框里打字不会误触折叠侧栏或弹出本面板。
      </Typography.Paragraph>
    </Modal>
  );
}
