'use client';

import React from 'react';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import CreateOrganizationForm from './CreateOrganizationForm';

export interface CreateOrganizationPopupProps {
  isOpen: boolean;
  onClose: () => void;
  onCreateOrganization: (payload: { name: string; description: string }) => Promise<void>;
}

const CreateOrganizationPopup: React.FC<CreateOrganizationPopupProps> = ({
  isOpen,
  onClose,
  onCreateOrganization,
}) => {
  const handleSubmit = async (name: string, description: string) => {
    try {
      await onCreateOrganization({ name, description });
    } catch (error) {
      console.error('Error creating organization:', error);
    }
  };

  return (
    <Dialog open={isOpen} onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="bg-background text-foreground">
        <DialogHeader>
          <DialogTitle>Create Organization</DialogTitle>
        </DialogHeader>
        <CreateOrganizationForm onSubmit={handleSubmit} onCancel={onClose} />
      </DialogContent>
    </Dialog>
  );
};

export default CreateOrganizationPopup;
