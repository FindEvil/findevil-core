import React from 'react';
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuTrigger,
} from "@/components/ui/context-menu"

interface ContextMenuProps {
  x: number;
  y: number;
  onAddTag: (tag: string) => void;
  onClose: () => void;
}

const CustomContextMenu: React.FC<ContextMenuProps> = ({ x, y, onAddTag, onClose }) => {
  return (
    <ContextMenu>
      <ContextMenuTrigger className="fixed" style={{ top: y, left: x, width: 1, height: 1 }} />
      <ContextMenuContent className="w-64">
        <ContextMenuItem onSelect={() => { onAddTag('malicious'); onClose(); }}>
          Add Malicious Tag
        </ContextMenuItem>
        <ContextMenuItem onSelect={() => { onAddTag('suspicious'); onClose(); }}>
          Add Suspicious Tag
        </ContextMenuItem>
        <ContextMenuItem onSelect={() => { onAddTag('good'); onClose(); }}>
          Add Good Tag
        </ContextMenuItem>
      </ContextMenuContent>
    </ContextMenu>
  );
};

export default CustomContextMenu;
