'use client';

import React from 'react';
import CreateOrganizationPopup, {
  type CreateOrganizationPopupProps,
} from './CreateOrganizationPopup';

interface CreateCasePopupProps {
  isOpen: boolean;
  onClose: () => void;
  onCreateCase: CreateOrganizationPopupProps['onCreateOrganization'];
}

/** @deprecated Use CreateOrganizationPopup */
const CreateCasePopup: React.FC<CreateCasePopupProps> = ({
  isOpen,
  onClose,
  onCreateCase,
}) => (
  <CreateOrganizationPopup
    isOpen={isOpen}
    onClose={onClose}
    onCreateOrganization={onCreateCase}
  />
);

export default CreateCasePopup;
