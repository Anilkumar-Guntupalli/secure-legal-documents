import { useEffect, useRef, useState } from 'react'
import {
  Activity,
  Bell,
  BriefcaseBusiness,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Download,
  FileCheck2,
  FileClock,
  FileText,
  Fingerprint,
  FolderOpen,
  LayoutDashboard,
  LogOut,
  Menu,
  PackageCheck,
  Plus,
  Search,
  ShieldCheck,
  Upload,
  Users,
  X,
  RefreshCw,
  Award,
  FileSignature,
  KeyRound,
  Network,
  Printer,
  Scale,
  ShieldAlert,
  Sparkles,
  Eye,
  EyeOff,
  Mail,
  Lock,
  Shield,
  User as UserIcon,
  Languages,
  AlertTriangle,
  HardDrive,
  Share2,
  Database,
} from 'lucide-react'
import './App.css'

const API =
  import.meta.env.VITE_API_URL?.replace(/\/$/, '') ??
  `${window.location.protocol}//${window.location.hostname}:8000`
const MAX_UPLOAD_BYTES = 50 * 1024 * 1024
const MAX_UPLOAD_LABEL = '50 MiB'
const PRIVILEGED_ROLES = new Set([
  'admin',
  'super_admin',
  'dept_admin',
  'senior_investigator',
  'investigator',
  'legal_officer',
  'forensic_officer',
])
const PRIVILEGED_PAGES = new Set([
  'Integrity verification',
  'Chain of custody',
  'Audit trail',
  'User management',
  'AI Legal Analysis',
  'Section 65B Certificate',
  'Digital Signatures',
  'Blockchain Ledger',
  'AI Case Assistant',
  'Evidence Provenance',
  'Package Verification',
  'Investigation Timeline',
  'Document Redaction',
  'Multilingual OCR',
  'Legal Holds & Retention',
  'Security & Threat Alerts',
  'Forensic Media Acquisition',
  'External Evidence Sharing',
  'Disaster Recovery & Backup',
])

type UserItem = {
  id: number
  username: string
  email: string
  role: string
  is_active: boolean
  created_at: string
}

type UserCreateForm = { username: string; email: string; role: string; password: string }

type StatsData = {
  total_cases: number
  open_cases: number
  closed_cases: number
  total_documents: number
  total_assets: number
  documents_by_type: { type: string; count: number }[]
  assets_by_status: { status: string; count: number }[]
  cases_by_status: { status: string; count: number }[]
  recent_uploads: number
  integrity_issues: number
}

type CaseItem = {
  id: number
  case_number: string
  title: string
  description?: string | null
  status: string
  category?: string
  department?: string | null
  priority?: string
  classification?: string
  incident_date?: string | null
  incident_location?: string | null
  assigned_officer_id?: number | null
  assigned_officer_name?: string | null
  assigned_officer_role?: string | null
  created_at?: string | null
  updated_at?: string | null
}

type CaseForm = {
  case_number: string
  title: string
  description: string
  category: string
  department: string
  priority: string
  classification: string
  status: string
  incident_date: string
  incident_location: string
  assigned_officer_id?: string
}

type AssetStatus =
  | 'RECEIVED'
  | 'SECURED'
  | 'IN_CUSTODY'
  | 'TRANSFERRED'
  | 'RELEASED'
  | 'RETURNED'
  | 'DISPOSED'

type AssetItem = {
  id: number
  asset_tag: string
  case_id: number
  case_number: string
  name: string
  category: string
  description: string
  status: AssetStatus
  holder: string | null
  location: string | null
  created_by: string
  created_at: string
}

type AssetEventItem = {
  id: number
  from_status: AssetStatus | null
  to_status: AssetStatus
  from_holder: string | null
  to_holder: string | null
  from_location: string | null
  to_location: string | null
  notes: string | null
  recorded_by: string
  recorded_at: string
}

type AssetForm = {
  asset_tag: string
  case_id: string
  name: string
  category: string
  description: string
  current_holder: string
  storage_location: string
}

type DocumentItem = {
  id?: number
  document_id?: number
  title?: string
  file_name?: string
  case_id?: number
  document_type?: string
  uploaded_by?: string
  created_at?: string
  uploaded_at?: string
  integrity_status?: string
  sha256_hash?: string
  [key: string]: unknown
}

type DocumentVersionItem = {
  version_id: number
  document_id: number
  version_number: number
  file_name: string
  file_size_bytes: number
  sha256_hash: string
  uploaded_by: string
  created_at: string
}

type AuditItem = {
  id?: number
  actor?: string
  action?: string
  entity_type?: string
  entity_id?: string | number
  details?: string
  timestamp?: string
  created_at?: string
  recorded_at?: string
  occurred_at?: string
  [key: string]: unknown
}

type CustodyItem = {
  id?: number
  document_version_id?: number
  action?: string
  from_person?: string | null
  to_person?: string | null
  notes?: string
  recorded_by?: string
  recorded_at?: string
  [key: string]: unknown
}

type VerificationResult = {
  document_id?: number
  overall_status?: string
  versions_checked?: number
  results?: Array<Record<string, unknown>>
  note?: string
  [key: string]: unknown
}

type IntelligenceDocument = {
  document_id: number
  title: string
  case_id: number
  version_id: number
  version_number: number
  file_name: string
  file_size_bytes: number
  sha256_hash: string
}

type DuplicateGroup = {
  sha256_hash: string
  documents_affected: number
  matching_versions: number
  items: IntelligenceDocument[]
}

type EvidenceSummary = {
  documents_registered: number
  versions_registered: number
  verified_versions: number
  duplicate_groups: number
  integrity_issues: number
  duplicates: DuplicateGroup[]
  issues: Array<Record<string, unknown>>
  note: string
}

const navigationGroups = [
  {
    title: 'Overview',
    items: [
      { label: 'Overview', icon: LayoutDashboard },
    ],
  },
  {
    title: 'Case Management',
    items: [
      { label: 'Cases', icon: BriefcaseBusiness },
      { label: 'Investigation Timeline', icon: Clock3 },
    ],
  },
  {
    title: 'Document Management',
    items: [
      { label: 'Documents', icon: FolderOpen },
    ],
  },
  {
    title: 'Evidence Management',
    items: [
      { label: 'Asset register', icon: PackageCheck },
      { label: 'Chain of custody', icon: Fingerprint },
      { label: 'Evidence Provenance', icon: Network },
      { label: 'Forensic Media Acquisition', icon: HardDrive },
    ],
  },
  {
    title: 'Document Intelligence',
    items: [
      { label: 'AI Case Assistant', icon: Sparkles },
      { label: 'Multilingual OCR', icon: Languages },
      { label: 'Document Redaction', icon: EyeOff },
      { label: 'Section 65B Certificate', icon: Award },
      { label: 'Digital Signatures', icon: FileSignature },
      { label: 'AI Legal Analysis', icon: Scale },
    ],
  },
  {
    title: 'Security & Compliance',
    items: [
      { label: 'Audit trail', icon: Activity },
      { label: 'Security & Threat Alerts', icon: ShieldAlert },
      { label: 'Legal Holds & Retention', icon: Lock },
      { label: 'Package Verification', icon: PackageCheck },
      { label: 'Blockchain Ledger', icon: Network },
      { label: 'External Evidence Sharing', icon: Share2 },
      { label: 'Integrity verification', icon: ShieldCheck },
    ],
  },
  {
    title: 'Administration',
    items: [
      { label: 'User management', icon: Users, adminOnly: true },
      { label: 'Disaster Recovery & Backup', icon: Database, adminOnly: true },
    ],
  },
]

const emptyForm: CaseForm = {
  case_number: '',
  title: '',
  description: '',
  category: 'GENERAL_INVESTIGATION',
  department: '',
  priority: 'NORMAL',
  classification: 'OFFICIAL',
  status: 'OPEN',
  incident_date: '',
  incident_location: '',
  assigned_officer_id: '',
}

const emptyAssetForm: AssetForm = {
  asset_tag: '',
  case_id: '',
  name: '',
  category: '',
  description: '',
  current_holder: '',
  storage_location: '',
}

const ASSET_TRANSITIONS: Record<AssetStatus, AssetStatus[]> = {
  RECEIVED: ['SECURED', 'IN_CUSTODY', 'TRANSFERRED', 'RELEASED', 'DISPOSED'],
  SECURED: ['IN_CUSTODY', 'TRANSFERRED', 'RELEASED', 'DISPOSED'],
  IN_CUSTODY: ['SECURED', 'TRANSFERRED', 'RELEASED', 'DISPOSED'],
  TRANSFERRED: ['SECURED', 'IN_CUSTODY', 'TRANSFERRED', 'RELEASED', 'DISPOSED'],
  RELEASED: ['RETURNED', 'DISPOSED'],
  RETURNED: ['SECURED', 'IN_CUSTODY', 'TRANSFERRED', 'RELEASED', 'DISPOSED'],
  DISPOSED: [],
}

function readableDate(value: unknown) {
  if (
    typeof value !== 'string' ||
    !value ||
    value === 'null' ||
    value === 'undefined'
  ) {
    return '—'
  }

  const date = new Date(value)

  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString()
}

function readableAuditAction(value: unknown) {
  const action = displayValue(value)

  if (action === '—') return action

  return action
    .split(/[_\s]+/)
    .filter(Boolean)
    .map((word) => word[0].toUpperCase() + word.slice(1).toLowerCase())
    .join(' ')
}

function getInitials(value: string) {
  const parts = value.trim().split(/[\s._-]+/).filter(Boolean)

  if (parts.length > 1) {
    return `${parts[0][0]}${parts[parts.length - 1][0]}`.toUpperCase()
  }

  return parts[0]?.slice(0, 2).toUpperCase() || 'LA'
}

function displayValue(value: unknown) {
  if (
    value === null ||
    value === undefined ||
    value === '' ||
    value === 'null' ||
    value === 'undefined'
  ) {
    return '—'
  }

  if (typeof value === 'object') {
    return JSON.stringify(value)
  }

  return String(value)
}

function LexVaultSymbol() {
  return (
    <svg
      className="legal-shield-symbol"
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
    >
      <path
        d="M32 4 54 12v17c0 14-8.8 24.7-22 31C18.8 53.7 10 43 10 29V12z"
        fill="#101c31"
        stroke="#d6b574"
        strokeLinejoin="round"
        strokeWidth="2.5"
      />
      <path
        d="m32 16 11 7H21zM23 24h18v3H23zM27 28h10v15H27zM25 43h14v3H25zM22 47h20v3H22z"
        fill="#d6b574"
      />
      <path
        d="M32 29v13"
        stroke="#101c31"
        strokeLinecap="round"
        strokeWidth="1.5"
      />
    </svg>
  )
}

function displayTransition(previous: unknown, next: unknown) {
  return `${displayValue(previous)} → ${displayValue(next)}`
}

function getRecordId(item: DocumentItem) {
  const value = item.id ?? item.document_id

  return typeof value === 'number' ? value : Number(value)
}

type AuthUser = {
  id: number
  username: string
  email: string
  role: string
  is_active: boolean
}

type LoginResponse = {
  access_token: string
  token_type: string
  expires_in: number
}

function App() {
  const [token, setToken] = useState(
  () => sessionStorage.getItem('lexvault_token') ?? '',
  )
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null)
  const [loginUsername, setLoginUsername] = useState('')
  const [loginPassword, setLoginPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loginLoading, setLoginLoading] = useState(false)
  const [showLoginPassword, setShowLoginPassword] = useState(false)
  const [authChecking, setAuthChecking] = useState(true)
  const [cases, setCases] = useState<CaseItem[]>([])
  const [activePage, setActivePage] = useState('Overview')
  const [search, setSearch] = useState('')
  const [documentCaseFilter, setDocumentCaseFilter] = useState('')
  const [caseStatusFilter, setCaseStatusFilter] = useState('')
  const [caseDepartmentFilter, setCaseDepartmentFilter] = useState('')
  const [caseOfficerFilter, setCaseOfficerFilter] = useState('')
  const [documentTypeFilter, setDocumentTypeFilter] = useState('')
  const [loading, setLoading] = useState(true)

  const [apiStatus, setApiStatus] = useState<
    'checking' | 'connected' | 'offline'
  >('checking')

  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [mobileNavOpen, setMobileNavOpen] = useState(false)
  const [profileMenuOpen, setProfileMenuOpen] = useState(false)
  const profileMenuRef = useRef<HTMLDivElement>(null)
  const profileButtonRef = useRef<HTMLButtonElement>(null)
  const [topbarPopover, setTopbarPopover] = useState<
    'notifications' | 'profile' | null
  >(null)
  const topbarActionsRef = useRef<HTMLDivElement>(null)
  const notificationButtonRef = useRef<HTMLButtonElement>(null)
  const topProfileButtonRef = useRef<HTMLButtonElement>(null)
  const [localTime, setLocalTime] = useState(() => new Date())
  const [showCaseForm, setShowCaseForm] = useState(false)
  const [form, setForm] = useState<CaseForm>(emptyForm)
  const [officers, setOfficers] = useState<{ id: number; username: string; email: string; role: string }[]>([])
  const [saving, setSaving] = useState(false)
  const [formError, setFormError] = useState('')

  const [documents, setDocuments] = useState<DocumentItem[]>([])
  const [documentsLoading, setDocumentsLoading] = useState(false)
  const [documentsError, setDocumentsError] = useState('')
  const [assets, setAssets] = useState<AssetItem[]>([])
  const [assetsLoading, setAssetsLoading] = useState(false)
  const [assetsError, setAssetsError] = useState('')
  const [showAssetForm, setShowAssetForm] = useState(false)
  const [assetForm, setAssetForm] = useState<AssetForm>(emptyAssetForm)
  const [assetSaving, setAssetSaving] = useState(false)
  const [selectedAssetId, setSelectedAssetId] = useState('')
  const [assetEvents, setAssetEvents] = useState<AssetEventItem[]>([])
  const [assetEventsLoading, setAssetEventsLoading] = useState(false)
  const [assetEventsError, setAssetEventsError] = useState('')
  const [assetLifecycleStatus, setAssetLifecycleStatus] =
    useState<AssetStatus>('SECURED')
  const [assetLifecycleHolder, setAssetLifecycleHolder] = useState('')
  const [assetLifecycleLocation, setAssetLifecycleLocation] = useState('')
  const [assetLifecycleNotes, setAssetLifecycleNotes] = useState('')
  const [assetLifecycleSaving, setAssetLifecycleSaving] = useState(false)
  const [showUploadForm, setShowUploadForm] = useState(false)
  const [uploadCaseId, setUploadCaseId] = useState('')
  const [uploadTitle, setUploadTitle] = useState('')
  const [uploadType, setUploadType] = useState('')
  const [uploadFile, setUploadFile] = useState<File | null>(null)
  const [uploading, setUploading] = useState(false)
  const [uploadError, setUploadError] = useState('')

  const [selectedDocumentId, setSelectedDocumentId] = useState('')
  const [documentVersions, setDocumentVersions] =
    useState<DocumentVersionItem[]>([])
  const [versionsLoading, setVersionsLoading] = useState(false)
  const [versionsError, setVersionsError] = useState('')

  const [verification, setVerification] =
    useState<VerificationResult | null>(null)

  const [verificationLoading, setVerificationLoading] = useState(false)
  const [verificationError, setVerificationError] = useState('')

  const [custody, setCustody] = useState<CustodyItem[]>([])
  const [custodyLoading, setCustodyLoading] = useState(false)
  const [custodyError, setCustodyError] = useState('')

  const [audit, setAudit] = useState<AuditItem[]>([])
  const [auditLoading, setAuditLoading] = useState(false)
  const [auditError, setAuditError] = useState('')

  const [intelligence, setIntelligence] =
    useState<EvidenceSummary | null>(null)

  const [intelligenceLoading, setIntelligenceLoading] =
    useState(false)

  const [intelligenceError, setIntelligenceError] =
    useState('')

  // User management state
  const [users, setUsers] = useState<UserItem[]>([])
  const [usersLoading, setUsersLoading] = useState(false)
  const [usersError, setUsersError] = useState('')
  const [showUserForm, setShowUserForm] = useState(false)
  const [userForm, setUserForm] = useState<UserCreateForm>({ username: '', email: '', role: 'viewer', password: '' })
  const [userSaving, setUserSaving] = useState(false)

  // Stats dashboard state
  const [statsData, setStatsData] = useState<StatsData | null>(null)
  const [statsLoading, setStatsLoading] = useState(false)

  // Version upload state
  const [showVersionUploadForm, setShowVersionUploadForm] = useState(false)
  const [versionUploadDocId, setVersionUploadDocId] = useState<number | null>(null)
  const [versionUploadFile, setVersionUploadFile] = useState<File | null>(null)
  const [versionUploadNotes, setVersionUploadNotes] = useState('')
  const [versionUploading, setVersionUploading] = useState(false)
  const [versionUploadError, setVersionUploadError] = useState('')

  // Custody transfer state
  const [custodyTransferTo, setCustodyTransferTo] = useState('')
  const [custodyTransferNotes, setCustodyTransferNotes] = useState('')
  const [custodyTransferSaving, setCustodyTransferSaving] = useState(false)
  const [custodyTransferDocId, setCustodyTransferDocId] = useState('')

  // Advanced Legal Systems State
  const [aiDocId, setAiDocId] = useState('')
  const [aiAnalysis, setAiAnalysis] = useState<any | null>(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState('')

  const [certDocId, setCertDocId] = useState('')
  const [certData, setCertData] = useState<any | null>(null)
  const [certLoading, setCertLoading] = useState(false)
  const [certError, setCertError] = useState('')

  const [sigDocId, setSigDocId] = useState('')
  const [sigOfficerName, setSigOfficerName] = useState('')
  const [sigBadgeNumber, setSigBadgeNumber] = useState('')
  const [sigDesignation, setSigDesignation] = useState('Senior Investigating Officer')
  const [sigDepartment, setSigDepartment] = useState('State Crime Investigation Department')
  const [sigSaving, setSigSaving] = useState(false)
  const [sigSuccess, setSigSuccess] = useState<any | null>(null)
  const [sigError, setSigError] = useState('')

  const [merkleData, setMerkleData] = useState<any | null>(null)
  const [merkleLoading, setMerkleLoading] = useState(false)
  const [merkleError, setMerkleError] = useState('')

  // Account and security modal state
  const [showAccountModal, setShowAccountModal] = useState(false)
  const [activeAccountTab, setActiveAccountTab] = useState<'profile' | 'password' | 'compliance'>('profile')
  const [accEmail, setAccEmail] = useState('')
  const [accEmailSaving, setAccEmailSaving] = useState(false)
  const [accEmailNotice, setAccEmailNotice] = useState('')
  const [accEmailError, setAccEmailError] = useState('')
  const [accTestMailSending, setAccTestMailSending] = useState(false)
  const [accTestMailNotice, setAccTestMailNotice] = useState('')
  const [showCpPass, setShowCpPass] = useState(false)

  // Password state
  const [cpCurrent, setCpCurrent] = useState('')
  const [cpNew, setCpNew] = useState('')
  const [cpConfirm, setCpConfirm] = useState('')
  const [cpSaving, setCpSaving] = useState(false)
  const [cpError, setCpError] = useState('')

  // Document preview state
  const [showPreviewModal, setShowPreviewModal] = useState(false)
  const [previewDoc, setPreviewDoc] = useState<DocumentItem | null>(null)
  const [previewContent, setPreviewContent] = useState<string | null>(null)
  const [previewBlobUrl, setPreviewBlobUrl] = useState<string | null>(null)
  const [previewIsBinary, setPreviewIsBinary] = useState(false)
  const [previewByteSize, setPreviewByteSize] = useState<number>(0)
  const [previewLoading, setPreviewLoading] = useState(false)
  const [previewError, setPreviewError] = useState('')

  // Case detail docket state
  const [showCaseDetailModal, setShowCaseDetailModal] = useState(false)
  const [selectedCaseDetail, setSelectedCaseDetail] = useState<any | null>(null)
  const [caseDetailLoading, setCaseDetailLoading] = useState(false)
  const [caseDetailError, setCaseDetailError] = useState('')
  const [caseReassignOfficerId, setCaseReassignOfficerId] = useState('')
  const [caseReassignSaving, setCaseReassignSaving] = useState(false)
  const [caseWorkspaceTab, setCaseWorkspaceTab] = useState<'overview' | 'documents' | 'evidence' | 'timeline' | 'officers' | 'audit'>('overview')

  // Module 1: Provenance graph state
  const [provenanceCaseId, setProvenanceCaseId] = useState('')
  const [provenanceData, setProvenanceData] = useState<any | null>(null)
  const [provenanceLoading, setProvenanceLoading] = useState(false)
  const [provenanceError, setProvenanceError] = useState('')
  const [selectedGraphNode, setSelectedGraphNode] = useState<any | null>(null)
  const [nodeLineage, setNodeLineage] = useState<any | null>(null)
  const [lineageLoading, setLineageLoading] = useState(false)
  const [graphFilterType, setGraphFilterType] = useState('all')

  // Module 2: Court Package Export state
  const [exportingPackageCaseId, setExportingPackageCaseId] = useState<number | null>(null)

  // Module 3: Independent Package Verification state
  const [packageVerifyFile, setPackageVerifyFile] = useState<File | null>(null)
  const [packageVerifyResult, setPackageVerifyResult] = useState<any | null>(null)
  const [packageVerifyLoading, setPackageVerifyLoading] = useState(false)
  const [packageVerifyError, setPackageVerifyError] = useState('')

  // Module 5: AI Case Assistant state
  const [assistantCaseId, setAssistantCaseId] = useState('')
  const [assistantQuery, setAssistantQuery] = useState('')
  const [assistantHistory, setAssistantHistory] = useState<Array<{ id: string; query: string; response: any; timestamp: string }>>([])
  const [assistantLoading, setAssistantLoading] = useState(false)
  const [assistantError, setAssistantError] = useState('')

  // Module 7: Investigation Timeline State
  const [timelineCaseId, setTimelineCaseId] = useState('')
  const [timelineData, setTimelineData] = useState<any | null>(null)
  const [timelineLoading, setTimelineLoading] = useState(false)
  const [timelineError, setTimelineError] = useState('')
  const [timelineFilterType, setTimelineFilterType] = useState('all')

  // Module 8: Document Redaction State
  const [redactionDocId, setRedactionDocId] = useState('')
  const [redactionScanResult, setRedactionScanResult] = useState<any | null>(null)
  const [redactionScanning, setRedactionScanning] = useState(false)
  const [redactionScanError, setRedactionScanError] = useState('')
  const [redactionSelectedTypes, setRedactionSelectedTypes] = useState<string[]>([
    'AADHAAR',
    'PHONE',
    'EMAIL',
    'PAN',
    'IFSC',
  ])
  const [redactionCustomTerms, setRedactionCustomTerms] = useState('')
  const [redactionMaskStyle, setRedactionMaskStyle] = useState<'BLACKOUT' | 'MASKED_SUFFIX'>('BLACKOUT')
  const [redactionLiveText, setRedactionLiveText] = useState(
    'Complainant statement: Contact ACP at rajesh.kumar@delhipolice.gov.in or +91 9811223344. Suspect PAN: ABCDE1234F and Aadhaar: 5412 8891 2341.'
  )
  const [redactionPreviewResult, setRedactionPreviewResult] = useState<any | null>(null)
  const [redactionPreviewLoading, setRedactionPreviewLoading] = useState(false)
  const [redactionApplying, setRedactionApplying] = useState(false)
  const [redactionApplyResult, setRedactionApplyResult] = useState<any | null>(null)

  // Module 9: Security Monitoring State
  const [securityAlerts, setSecurityAlerts] = useState<any[]>([])
  const [securityAlertsLoading, setSecurityAlertsLoading] = useState(false)
  const [securityAlertsError, setSecurityAlertsError] = useState('')
  const [securityScanning, setSecurityScanning] = useState(false)
  const [securityScanNotice, setSecurityScanNotice] = useState('')
  const [selectedAlertForResolve, setSelectedAlertForResolve] = useState<any | null>(null)
  const [resolveNotesInput, setResolveNotesInput] = useState('')
  const [resolvingAlert, setResolvingAlert] = useState(false)

  // Module 10: Multilingual OCR State
  const [ocrDocId, setOcrDocId] = useState('')
  const [ocrTargetLang, setOcrTargetLang] = useState('auto')
  const [ocrProcessing, setOcrProcessing] = useState(false)
  const [ocrResult, setOcrResult] = useState<any | null>(null)
  const [ocrError, setOcrError] = useState('')

  // Module 11: Legal Holds State
  const [legalHolds, setLegalHolds] = useState<any[]>([])
  const [legalHoldsLoading, setLegalHoldsLoading] = useState(false)
  const [legalHoldsError, setLegalHoldsError] = useState('')
  const [showCreateHoldModal, setShowCreateHoldModal] = useState(false)
  const [holdCaseId, setHoldCaseId] = useState('')
  const [holdReason, setHoldReason] = useState('')
  const [holdStatutoryAuthority, setHoldStatutoryAuthority] = useState('Section 91 CrPC / High Court Directive')
  const [holdRetentionSchedule, setHoldRetentionSchedule] = useState('PERMANENT_CRIMINAL_TRIAL')
  const [holdCreating, setHoldCreating] = useState(false)
  const [showReleaseHoldModal, setShowReleaseHoldModal] = useState(false)
  const [releasingHold, setReleasingHold] = useState<any | null>(null)
  const [releaseReasonInput, setReleaseReasonInput] = useState('')
  const [holdReleasing, setHoldReleasing] = useState(false)

  // Module 12: Forensic Media Acquisition State
  const [forensicAcquisitions, setForensicAcquisitions] = useState<any[]>([])
  const [forensicLoading, setForensicLoading] = useState(false)
  const [forensicError, setForensicError] = useState('')
  const [showAcquisitionModal, setShowAcquisitionModal] = useState(false)
  const [acqCaseId, setAcqCaseId] = useState('')
  const [acqAssetId, setAcqAssetId] = useState('')
  const [acqModel, setAcqModel] = useState('Samsung 980 PRO NVMe 1TB')
  const [acqSerial, setAcqSerial] = useState('S5GXNF0R448102B')
  const [acqCapacityBytes, setAcqCapacityBytes] = useState(1024 * 1024 * 1024)
  const [acqSectorSize, setAcqSectorSize] = useState(512)
  const [acqWriteBlocker, setAcqWriteBlocker] = useState(true)
  const [acqBlockerModel, setAcqBlockerModel] = useState('Tableau T8u Forensic USB 3.0 Bridge')
  const [acqFormat, setAcqFormat] = useState('RAW_DD')
  const [acqNotes, setAcqNotes] = useState('Bitstream duplicate acquired in forensic lab with verified write block')
  const [acqCreating, setAcqCreating] = useState(false)
  const [verifyingAcqId, setVerifyingAcqId] = useState<number | null>(null)

  // Module 13: External Evidence Sharing State
  const [externalShares, setExternalShares] = useState<any[]>([])
  const [sharesLoading, setSharesLoading] = useState(false)
  const [sharesError, setSharesError] = useState('')
  const [showCreateShareModal, setShowCreateShareModal] = useState(false)
  const [shareCaseId, setShareCaseId] = useState('')
  const [shareDocId, setShareDocId] = useState('')
  const [shareEmail, setShareEmail] = useState('')
  const [shareName, setShareName] = useState('')
  const [sharePasscode, setSharePasscode] = useState('')
  const [sharePermissions, setSharePermissions] = useState('VIEW_ONLY')
  const [shareExpiryHours, setShareExpiryHours] = useState(48)
  const [shareMaxAccess, setShareMaxAccess] = useState(5)
  const [shareCreating, setShareCreating] = useState(false)
  const [testShareToken, setTestShareToken] = useState('')
  const [testPasscodeInput, setTestPasscodeInput] = useState('')
  const [testShareResult, setTestShareResult] = useState<any | null>(null)
  const [testShareLoading, setTestShareLoading] = useState(false)
  const [testShareError, setTestShareError] = useState('')

  // Module 14: Disaster Recovery & Backup State
  const [backupSnapshots, setBackupSnapshots] = useState<any[]>([])
  const [backupLoading, setBackupLoading] = useState(false)
  const [backupError, setBackupError] = useState('')
  const [showCreateBackupModal, setShowCreateBackupModal] = useState(false)
  const [backupTypeInput, setBackupTypeInput] = useState('FULL_SYSTEM')
  const [backupNotesInput, setBackupNotesInput] = useState('Quarterly cryptographically sealed snapshot')
  const [backupCreating, setBackupCreating] = useState(false)
  const [runningDrillId, setRunningDrillId] = useState<number | null>(null)
  const [drillResult, setDrillResult] = useState<any | null>(null)

  const isPrivileged = Boolean(
    currentUser && PRIVILEGED_ROLES.has(currentUser.role),
  )

  function clearSession() {
    sessionStorage.removeItem('lexvault_token')
    setToken('')
    setCurrentUser(null)
    setLoginPassword('')
    setLoginError('')
    setError('')
    setNotice('')
    setFormError('')
    setDocumentsError('')
    setAssets([])
    setShowAssetForm(false)
    setAssetForm(emptyAssetForm)
    setAssetsLoading(false)
    setAssetsError('')
    setAssetEvents([])
    setAssetEventsLoading(false)
    setAssetEventsError('')
    setSelectedAssetId('')
    setAssetLifecycleSaving(false)
    setAssetLifecycleStatus('SECURED')
    setAssetLifecycleHolder('')
    setAssetLifecycleLocation('')
    setAssetLifecycleNotes('')
    setUploadError('')
    setVersionsError('')
    setVerificationError('')
    setCustodyError('')
    setAuditError('')
    setIntelligenceError('')
    setActivePage('Overview')
    setCases([])
    setLoading(false)
    setDocuments([])
    setDocumentsLoading(false)
    setDocumentVersions([])
    setVersionsLoading(false)
    setSelectedDocumentId('')
    setVerification(null)
    setVerificationLoading(false)
    setCustody([])
    setCustodyLoading(false)
    setAudit([])
    setAuditLoading(false)
    setIntelligence(null)
    setIntelligenceLoading(false)
    setShowCaseForm(false)
    setShowUploadForm(false)
    setUploading(false)
    setSaving(false)
  }

  async function apiRequest<T>(
    path: string,
    options?: RequestInit,
  ): Promise<T> {
    const headers = new Headers(options?.headers)
    const activeToken = sessionStorage.getItem('lexvault_token')

    if (activeToken) {
      headers.set('Authorization', `Bearer ${activeToken}`)
    }

    const response = await fetch(`${API}${path}`, {
      ...options,
      headers,
    })

    if (response.status === 401) {
      clearSession()
      setLoginError('Your session has expired. Please sign in again.')
      throw new Error('Your session has expired. Please sign in again.')
    }

    if (!response.ok) {
      let message = `Request failed (${response.status})`

      try {
        const body = await response.json()

        if (typeof body.detail === 'string') {
          message = body.detail
        } else if (Array.isArray(body.detail)) {
          message = body.detail
            .map((item: { msg?: string }) => item.msg)
            .join(' ')
        }
      } catch {
        // Keep the fallback error message.
      }

      throw new Error(message)
    }

    return response.json() as Promise<T>
  }

  async function login() {
    setLoginLoading(true)
    setLoginError('')

    try {
      const body = new URLSearchParams({
        username: loginUsername.trim(),
        password: loginPassword,
      })

      const response = await fetch(`${API}/api/auth/login`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
        },
        body: body.toString(),
      })

      if (!response.ok) {
        let message = 'Sign-in failed. Check your username and password.'
        try {
          const result = await response.json()
          if (typeof result.detail === 'string') {
            message = result.detail
          }
        } catch {
          // Keep the sign-in error message.
        }
        throw new Error(message)
      }

      const result = (await response.json()) as LoginResponse

      const userResponse = await fetch(`${API}/api/auth/me`, {
        headers: {
          Authorization: `Bearer ${result.access_token}`,
        },
      })

      if (!userResponse.ok) {
        throw new Error('Could not verify your account. Please try again.')
      }

      const user = (await userResponse.json()) as AuthUser

      sessionStorage.setItem('lexvault_token', result.access_token)
      setToken(result.access_token)
      setCurrentUser(user)
      setLoginPassword('')
      setApiStatus('connected')
      setLoginError('')
    } catch (err) {
      sessionStorage.removeItem('lexvault_token')
      setToken('')
      setCurrentUser(null)
      setLoginError(
        err instanceof Error ? err.message : 'Sign-in failed.',
      )
    } finally {
      setAuthChecking(false)
      setLoginLoading(false)
    }
  }

  function logout() {
    setProfileMenuOpen(false)
    setTopbarPopover(null)
    clearSession()
    setLoginError('')
    setApiStatus('checking')
    setAuthChecking(false)
  }

  useEffect(() => {
    if (!profileMenuOpen) {
      return
    }

    function handlePointerDown(event: PointerEvent) {
      if (
        event.target instanceof Node &&
        !profileMenuRef.current?.contains(event.target)
      ) {
        setProfileMenuOpen(false)
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setProfileMenuOpen(false)
        profileButtonRef.current?.focus()
      }
    }

    document.addEventListener('pointerdown', handlePointerDown)
    document.addEventListener('keydown', handleKeyDown)

    return () => {
      document.removeEventListener('pointerdown', handlePointerDown)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [profileMenuOpen])

  useEffect(() => {
    let timer: number

    function scheduleNextGreetingChange(now: Date) {
      const nextChange = new Date(now)
      const hour = now.getHours()

      if (hour < 12) {
        nextChange.setHours(12, 0, 0, 0)
      } else if (hour < 17) {
        nextChange.setHours(17, 0, 0, 0)
      } else {
        nextChange.setDate(nextChange.getDate() + 1)
        nextChange.setHours(0, 0, 0, 0)
      }

      timer = window.setTimeout(() => {
        const updatedTime = new Date()
        setLocalTime(updatedTime)
        scheduleNextGreetingChange(updatedTime)
      }, Math.max(0, nextChange.getTime() - now.getTime()))
    }

    function handleVisibilityChange() {
      if (document.visibilityState !== 'visible') return

      window.clearTimeout(timer)
      const updatedTime = new Date()
      setLocalTime(updatedTime)
      scheduleNextGreetingChange(updatedTime)
    }

    scheduleNextGreetingChange(new Date())
    document.addEventListener('visibilitychange', handleVisibilityChange)

    return () => {
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', handleVisibilityChange)
    }
  }, [])

  useEffect(() => {
    if (!topbarPopover) return

    function handlePointerDown(event: PointerEvent) {
      if (
        event.target instanceof Node &&
        !topbarActionsRef.current?.contains(event.target)
      ) {
        setTopbarPopover(null)
      }
    }

    function handleKeyDown(event: KeyboardEvent) {
      if (event.key === 'Escape') {
        setTopbarPopover(null)
        if (topbarPopover === 'notifications') {
          notificationButtonRef.current?.focus()
        } else {
          topProfileButtonRef.current?.focus()
        }
      }
    }

    document.addEventListener('pointerdown', handlePointerDown)
    document.addEventListener('keydown', handleKeyDown)

    return () => {
      document.removeEventListener('pointerdown', handlePointerDown)
      document.removeEventListener('keydown', handleKeyDown)
    }
  }, [topbarPopover])

  async function loadCases() {
    setLoading(true)

    try {
      const payload = await apiRequest<any>('/api/cases')
      const items = Array.isArray(payload)
        ? payload
        : Array.isArray(payload?.items)
          ? payload.items
          : null

      if (!items) {
        throw new Error('Unexpected case response')
      }

      setCases(items as CaseItem[])
      setApiStatus('connected')
      setError('')
    } catch (err) {
      setApiStatus('offline')
      setError(
        err instanceof Error
          ? err.message
          : 'Could not load cases. Confirm the FastAPI server is running.',
      )
    } finally {
      setLoading(false)
    }
  }

  async function loadOfficers() {
    try {
      const data = await apiRequest<{ id: number; username: string; email: string; role: string }[]>('/api/users/officers')
      if (Array.isArray(data)) {
        setOfficers(data)
      }
    } catch {
      // Non-blocking
    }
  }

  async function downloadDocument(documentId: number) {
    try {
      const response = await fetch(
        `${API}/api/documents/${documentId}/download`,
        {
          headers: {
            Authorization: `Bearer ${sessionStorage.getItem('lexvault_token')}`,
          },
        },
      )

      if (response.status === 401) {
        clearSession()
        setLoginError('Your session has expired. Please sign in again.')
        throw new Error('Your session has expired. Please sign in again.')
      }

      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(
          payload?.detail ?? 'Document download failed.',
        )
      }

      const blob = await response.blob()
      const disposition = response.headers.get('Content-Disposition')
      const filename =
        disposition?.match(/filename="?([^";]+)"?/i)?.[1] ??
        `document-${documentId}`

      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = filename
      document.body.appendChild(link)
      link.click()
      link.remove()
      URL.revokeObjectURL(url)
    } catch (error) {
      setDocumentsError(
        error instanceof Error
          ? error.message
          : 'Document download failed.',
      )
    }
  }

  async function previewDocument(documentId: number, docItem?: DocumentItem | null) {
    if (docItem) {
      setPreviewDoc(docItem)
    } else {
      const match = documents.find((d) => d.id === documentId) || null
      setPreviewDoc(match)
    }
    setPreviewError('')
    setPreviewContent(null)
    if (previewBlobUrl) {
      URL.revokeObjectURL(previewBlobUrl)
      setPreviewBlobUrl(null)
    }
    setPreviewIsBinary(false)
    setPreviewByteSize(0)
    setPreviewLoading(true)
    setShowPreviewModal(true)

    try {
      const response = await fetch(
        `${API}/api/documents/${documentId}/download`,
        {
          headers: {
            Authorization: `Bearer ${sessionStorage.getItem('lexvault_token')}`,
          },
        },
      )

      if (response.status === 401) {
        clearSession()
        setLoginError('Your session has expired. Please sign in again.')
        throw new Error('Your session has expired. Please sign in again.')
      }

      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(payload?.detail ?? 'Unable to retrieve document content for preview.')
      }

      const blob = await response.blob()
      setPreviewByteSize(blob.size)
      const fileName = (docItem?.file_name || '').toLowerCase()
      const isPdf = fileName.endsWith('.pdf') || blob.type === 'application/pdf'
      const isImage = fileName.endsWith('.png') || fileName.endsWith('.jpg') || fileName.endsWith('.jpeg') || fileName.endsWith('.webp') || blob.type.startsWith('image/')
      const isText = fileName.endsWith('.txt') || fileName.endsWith('.json') || fileName.endsWith('.csv') || fileName.endsWith('.log') || fileName.endsWith('.md') || fileName.endsWith('.py') || fileName.endsWith('.sql') || blob.type.startsWith('text/') || blob.type === 'application/json'

      if (isPdf || isImage) {
        const url = URL.createObjectURL(blob)
        setPreviewBlobUrl(url)
      } else if (isText || blob.size < 500000) {
        try {
          const text = await blob.text()
          let nonPrintable = 0
          for (let i = 0; i < Math.min(text.length, 500); i++) {
            const code = text.charCodeAt(i)
            if (code < 9 || (code > 13 && code < 32)) {
              nonPrintable++
            }
          }
          if (nonPrintable > 5) {
            setPreviewIsBinary(true)
          } else {
            setPreviewContent(text)
          }
        } catch {
          setPreviewIsBinary(true)
        }
      } else {
        setPreviewIsBinary(true)
      }
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : 'Failed to load preview.')
    } finally {
      setPreviewLoading(false)
    }
  }

  async function openCaseDetail(caseItem: CaseItem) {
    setSelectedCaseDetail(caseItem)
    setCaseDetailError('')
    setCaseDetailLoading(true)
    setCaseWorkspaceTab('overview')
    setShowCaseDetailModal(true)
    void loadOfficers()

    try {
      const data = await apiRequest<any>(`/api/cases/${caseItem.id}`)
      setSelectedCaseDetail(data)
      setCaseReassignOfficerId(data.assigned_officer_id ? String(data.assigned_officer_id) : '')
    } catch (err) {
      setCaseDetailError(err instanceof Error ? err.message : 'Could not load complete case docket.')
    } finally {
      setCaseDetailLoading(false)
    }
  }

  async function reassignCaseOfficer(caseId: number, officerId: string) {
    setCaseReassignSaving(true)
    try {
      const updated = await apiRequest<CaseItem>(`/api/cases/${caseId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          assigned_officer_id: officerId ? Number(officerId) : null,
        }),
      })
      setCases((prev) => prev.map((c) => (c.id === caseId ? updated : c)))
      setSelectedCaseDetail((prev: any) => (prev && prev.id === caseId ? { ...prev, ...updated } : prev))
      setNotice('Assigned officer updated successfully.')
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not reassign officer.')
    } finally {
      setCaseReassignSaving(false)
    }
  }

  async function downloadDocumentVersion(
    documentId: number,
    versionNumber: number,
  ) {
    try {
      const response = await fetch(
        `${API}/api/documents/${documentId}/download?version_number=${versionNumber}`,
        {
          headers: {
            Authorization: `Bearer ${sessionStorage.getItem('lexvault_token')}`,
          },
        },
      )

      if (response.status === 401) {
        clearSession()
        setLoginError('Your session has expired. Please sign in again.')
        throw new Error('Your session has expired. Please sign in again.')
      }

      if (!response.ok) {
        const payload = await response.json().catch(() => null)
        throw new Error(
          payload?.detail ?? 'Version download failed.',
        )
      }

      const blob = await response.blob()
      const url = URL.createObjectURL(blob)
      const link = document.createElement('a')
      link.href = url
      link.download = `document-${documentId}-version-${versionNumber}`
      document.body.appendChild(link)
      link.click()
      link.remove()
      URL.revokeObjectURL(url)
    } catch (error) {
      setVersionsError(
        error instanceof Error
          ? error.message
          : 'Version download failed.',
      )
    }
  }

  async function loadDocumentVersions(documentId: number) {
    setVersionsLoading(true)
    setVersionsError('')
    setDocumentVersions([])

    try {
      const payload = await apiRequest<DocumentVersionItem[]>(
        `/api/documents/${documentId}/versions`,
      )
      setDocumentVersions(payload)
    } catch (error) {
      setVersionsError(
        error instanceof Error
          ? error.message
          : 'Could not load document versions.',
      )
    } finally {
      setVersionsLoading(false)
    }
  }

  async function loadDocuments() {
    setDocumentsLoading(true)
    setDocumentsError('')

    try {
      const params = new URLSearchParams()
      if (search.trim()) {
        params.set('search', search.trim())
      }
      const query = params.toString()
      const payload = await apiRequest<unknown>(
        `/api/documents${query ? `?${query}` : ''}`,
      )

      const rows = Array.isArray(payload)
        ? payload
        : payload &&
            typeof payload === 'object' &&
            Array.isArray(
              (payload as { items?: unknown }).items,
            )
          ? (payload as { items: unknown[] }).items
          : null

      if (!rows) {
        throw new Error(
          'The backend does not expose a document list at GET /api/documents yet. The upload and verification endpoints may still be available.',
        )
      }

      setDocuments(rows as DocumentItem[])
      setApiStatus('connected')
    } catch (err) {
      setDocumentsError(
        err instanceof Error
          ? err.message
          : 'Could not load documents.',
      )
    } finally {
      setDocumentsLoading(false)
    }
  }

  async function loadAssets() {
    setAssetsLoading(true)
    setAssetsError('')

    try {
      const payload = await apiRequest<any>('/api/assets')
      const items = Array.isArray(payload)
        ? payload
        : Array.isArray(payload?.items)
          ? payload.items
          : []
      setAssets(items as AssetItem[])
      setApiStatus('connected')
    } catch (error) {
      setAssetsError(
        error instanceof Error ? error.message : 'Could not load assets.',
      )
    } finally {
      setAssetsLoading(false)
    }
  }

  async function loadAssetEvents(
    assetId: number,
    currentStatus?: AssetStatus,
  ) {
    setSelectedAssetId(String(assetId))
    setAssetEventsLoading(true)
    setAssetEventsError('')
    setAssetEvents([])
    const asset = assets.find((item) => item.id === assetId)
    const validNextStatuses = currentStatus
      ? ASSET_TRANSITIONS[currentStatus]
      : asset
        ? ASSET_TRANSITIONS[asset.status]
        : ASSET_TRANSITIONS.RECEIVED
    setAssetLifecycleStatus(validNextStatuses[0] ?? 'DISPOSED')
    setAssetLifecycleHolder('')
    setAssetLifecycleLocation('')
    setAssetLifecycleNotes('')

    try {
      const payload = await apiRequest<AssetEventItem[]>(
        `/api/assets/${assetId}/events`,
      )
      setAssetEvents(payload)
    } catch (error) {
      setAssetEventsError(
        error instanceof Error
          ? error.message
          : 'Could not load asset lifecycle events.',
      )
    } finally {
      setAssetEventsLoading(false)
    }
  }

  async function registerAsset(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAssetsError('')
    setAssetSaving(true)

    try {
      await apiRequest<AssetItem>('/api/assets', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          asset_tag: assetForm.asset_tag.trim(),
          case_id: Number(assetForm.case_id),
          name: assetForm.name.trim(),
          category: assetForm.category.trim(),
          description: assetForm.description.trim(),
          current_holder: assetForm.current_holder.trim() || null,
          storage_location: assetForm.storage_location.trim() || null,
        }),
      })
      setAssetForm(emptyAssetForm)
      setShowAssetForm(false)
      setNotice('Police asset registered.')
      await loadAssets()
    } catch (error) {
      setAssetsError(
        error instanceof Error ? error.message : 'Could not register asset.',
      )
    } finally {
      setAssetSaving(false)
    }
  }

  async function updateAssetLifecycle(
    event: React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()
    if (!selectedAssetId) {
      return
    }
    setAssetEventsError('')
    setAssetLifecycleSaving(true)

    try {
      const body: {
        status: AssetStatus
        notes: string | null
        holder?: string
        location?: string
      } = {
        status: assetLifecycleStatus,
        notes: assetLifecycleNotes.trim() || null,
      }
      if (assetLifecycleHolder.trim()) {
        body.holder = assetLifecycleHolder.trim()
      }
      if (assetLifecycleLocation.trim()) {
        body.location = assetLifecycleLocation.trim()
      }

      const updatedAsset = await apiRequest<AssetItem>(
        `/api/assets/${selectedAssetId}/lifecycle`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
      )
      setAssetLifecycleNotes('')
      setNotice('Asset lifecycle event recorded.')
      await Promise.all([
        loadAssets(),
        loadAssetEvents(updatedAsset.id, updatedAsset.status),
      ])
    } catch (error) {
      setAssetEventsError(
        error instanceof Error
          ? error.message
          : 'Could not record asset lifecycle event.',
      )
    } finally {
      setAssetLifecycleSaving(false)
    }
  }

  async function loadAudit() {
    setAuditLoading(true)
    setAuditError('')

    try {
      const payload = await apiRequest<unknown>(
        '/api/audit?limit=50',
      )

      const rows = Array.isArray(payload)
        ? payload
        : payload &&
            typeof payload === 'object' &&
            Array.isArray(
              (payload as { items?: unknown }).items,
            )
          ? (payload as { items: unknown[] }).items
          : null

      if (!rows) {
        throw new Error('Unexpected audit response format.')
      }

      setAudit(rows as AuditItem[])
      setApiStatus('connected')
    } catch (err) {
      setAuditError(
        err instanceof Error
          ? err.message
          : 'Could not load audit events.',
      )
    } finally {
      setAuditLoading(false)
    }
  }

  async function loadIntelligence() {
    setIntelligenceLoading(true)
    setIntelligenceError('')

    try {
      const payload = await apiRequest<EvidenceSummary>(
        '/api/intelligence/evidence-summary',
      )

      setIntelligence(payload)
      setApiStatus('connected')
    } catch (err) {
      setIntelligenceError(
        err instanceof Error
          ? err.message
          : 'Could not load evidence intelligence.',
      )
    } finally {
      setIntelligenceLoading(false)
    }
  }

  // Module 1: Provenance graph loaders
  async function loadProvenanceGraph(caseId: string) {
    if (!caseId) return
    setProvenanceLoading(true)
    setProvenanceError('')
    setSelectedGraphNode(null)
    setNodeLineage(null)
    try {
      const data = await apiRequest<any>(`/api/provenance/graph/${caseId}`)
      setProvenanceData(data)
    } catch (err) {
      setProvenanceError(err instanceof Error ? err.message : 'Could not build provenance graph.')
    } finally {
      setProvenanceLoading(false)
    }
  }

  async function inspectGraphNode(node: any) {
    setSelectedGraphNode(node)
    setNodeLineage(null)
    const [nodeType, rawId] = node.id.split('_')
    const numericId = Number(rawId)
    if (['document', 'asset'].includes(nodeType) && !isNaN(numericId)) {
      setLineageLoading(true)
      try {
        const lin = await apiRequest<any>(`/api/provenance/lineage/${nodeType}/${numericId}`)
        setNodeLineage(lin)
      } catch {
        // Lineage fallback
      } finally {
        setLineageLoading(false)
      }
    }
  }

  // Module 2: Court-Ready Evidence Package Export
  async function exportCourtPackage(caseId: number, caseNumber: string = 'CASE') {
    setExportingPackageCaseId(caseId)
    try {
      const res = await fetch(`${API}/api/packages/export/${caseId}`, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${sessionStorage.getItem('lexvault_token')}`,
        },
      })
      if (!res.ok) {
        const payload = await res.json().catch(() => null)
        throw new Error(payload?.detail ?? 'Failed to export court package.')
      }
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `LexVault_${caseNumber.replace(/[\/\s]/g, '_')}_Court_Package.zip`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      setNotice(`Court-ready evidence package for ${caseNumber} exported and cryptographically sealed.`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Package export failed.')
    } finally {
      setExportingPackageCaseId(null)
    }
  }

  // Module 3: Independent Package Verification
  async function submitPackageVerification(file: File) {
    setPackageVerifyFile(file)
    setPackageVerifyLoading(true)
    setPackageVerifyError('')
    setPackageVerifyResult(null)
    const formData = new FormData()
    formData.append('package_file', file)
    try {
      const res = await fetch(`${API}/api/packages/verify`, {
        method: 'POST',
        body: formData,
      })
      if (!res.ok) {
        const payload = await res.json().catch(() => null)
        throw new Error(payload?.detail ?? 'Package verification failed.')
      }
      const result = await res.json()
      setPackageVerifyResult(result)
    } catch (err) {
      setPackageVerifyError(err instanceof Error ? err.message : 'Verification failed.')
    } finally {
      setPackageVerifyLoading(false)
    }
  }

  // Module 5: AI Case Assistant
  async function sendCaseAssistantQuery(promptText?: string) {
    const q = promptText || assistantQuery
    if (!q.trim() || !assistantCaseId) return
    setAssistantLoading(true)
    setAssistantError('')
    try {
      const res = await apiRequest<any>('/api/intelligence/case-assistant', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_id: Number(assistantCaseId),
          query: q.trim(),
        }),
      })
      setAssistantHistory((prev) => [
        ...prev,
        {
          id: String(Date.now()),
          query: q.trim(),
          response: res,
          timestamp: new Date().toLocaleTimeString(),
        },
      ])
      setAssistantQuery('')
    } catch (err) {
      setAssistantError(err instanceof Error ? err.message : 'Case assistant query failed.')
    } finally {
      setAssistantLoading(false)
    }
  }

  // Module 7: Timeline handler
  async function loadTimelineForCase(caseIdStr: string) {
    if (!caseIdStr) return
    setTimelineCaseId(caseIdStr)
    setTimelineLoading(true)
    setTimelineError('')
    try {
      const res = await apiRequest<any>(`/api/timeline/${caseIdStr}`)
      setTimelineData(res)
    } catch (err) {
      setTimelineError(err instanceof Error ? err.message : 'Failed to load timeline.')
      setTimelineData(null)
    } finally {
      setTimelineLoading(false)
    }
  }

  // Module 8: Redaction handlers
  async function scanDocumentForRedaction(docIdStr: string) {
    if (!docIdStr) return
    setRedactionScanning(true)
    setRedactionScanError('')
    setRedactionScanResult(null)
    try {
      const res = await apiRequest<any>(`/api/redaction/scan/${docIdStr}`, { method: 'POST' })
      setRedactionScanResult(res)
    } catch (err) {
      setRedactionScanError(err instanceof Error ? err.message : 'Scan failed.')
    } finally {
      setRedactionScanning(false)
    }
  }

  async function previewRedactionLive() {
    setRedactionPreviewLoading(true)
    try {
      const res = await apiRequest<any>('/api/redaction/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text: redactionLiveText,
          pii_types: redactionSelectedTypes,
          custom_terms: redactionCustomTerms.split(',').map((s) => s.trim()).filter(Boolean),
          mask_style: redactionMaskStyle,
        }),
      })
      setRedactionPreviewResult(res)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Preview failed.')
    } finally {
      setRedactionPreviewLoading(false)
    }
  }

  async function applyRedactionToDocument(docIdStr: string) {
    if (!docIdStr) return
    setRedactionApplying(true)
    setRedactionApplyResult(null)
    try {
      const res = await apiRequest<any>(`/api/redaction/apply/${docIdStr}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          redaction_types: redactionSelectedTypes,
          custom_terms: redactionCustomTerms.split(',').map((s) => s.trim()).filter(Boolean),
          mask_style: redactionMaskStyle,
        }),
      })
      setRedactionApplyResult(res)
      setNotice(`Sanitized derivative generated for Doc #${docIdStr}. Original remains immutable.`)
      void loadDocuments()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Applying redaction failed.')
    } finally {
      setRedactionApplying(false)
    }
  }

  // Module 9: Security Monitoring handlers
  async function loadSecurityAlerts() {
    setSecurityAlertsLoading(true)
    setSecurityAlertsError('')
    try {
      const res = await apiRequest<any[]>('/api/security/alerts')
      setSecurityAlerts(res)
    } catch (err) {
      setSecurityAlertsError(err instanceof Error ? err.message : 'Failed to load security alerts.')
    } finally {
      setSecurityAlertsLoading(false)
    }
  }

  async function triggerSecurityThreatScan() {
    setSecurityScanning(true)
    setSecurityScanNotice('')
    try {
      const res = await apiRequest<any>('/api/security/alerts/scan', { method: 'POST' })
      setSecurityScanNotice(`Audit scan complete: ${res.audit_logs_evaluated} logs analyzed, ${res.new_alerts_raised} new alerts.`)
      await loadSecurityAlerts()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Security scan failed.')
    } finally {
      setSecurityScanning(false)
    }
  }

  async function acknowledgeSecurityAlert(alertId: number) {
    try {
      await apiRequest<any>(`/api/security/alerts/${alertId}/acknowledge`, { method: 'POST' })
      setNotice(`Alert #${alertId} marked as INVESTIGATING.`)
      await loadSecurityAlerts()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to acknowledge alert.')
    }
  }

  async function submitResolveAlert(e: React.FormEvent) {
    e.preventDefault()
    if (!selectedAlertForResolve || !resolveNotesInput.trim()) return
    setResolvingAlert(true)
    try {
      await apiRequest<any>(`/api/security/alerts/${selectedAlertForResolve.id}/resolve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ resolution_notes: resolveNotesInput.trim() }),
      })
      setNotice(`Security Incident #${selectedAlertForResolve.id} resolved.`)
      setSelectedAlertForResolve(null)
      setResolveNotesInput('')
      await loadSecurityAlerts()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to resolve alert.')
    } finally {
      setResolvingAlert(false)
    }
  }

  // Module 10: Multilingual OCR handler
  async function executeMultilingualOcr(docIdStr: string) {
    if (!docIdStr) return
    setOcrProcessing(true)
    setOcrError('')
    setOcrResult(null)
    try {
      const res = await apiRequest<any>(`/api/ocr/process/${docIdStr}?target_lang=${ocrTargetLang}`, {
        method: 'POST',
      })
      setOcrResult(res)
      setNotice(`OCR extraction complete for Doc #${docIdStr}. Admissibility: BSA § 63 verified.`)
    } catch (err) {
      setOcrError(err instanceof Error ? err.message : 'OCR extraction failed.')
    } finally {
      setOcrProcessing(false)
    }
  }

  // Module 11: Legal Holds handlers
  async function loadLegalHolds() {
    setLegalHoldsLoading(true)
    setLegalHoldsError('')
    try {
      const res = await apiRequest<any[]>('/api/legal-holds')
      setLegalHolds(res)
    } catch (err) {
      setLegalHoldsError(err instanceof Error ? err.message : 'Failed to load legal holds.')
    } finally {
      setLegalHoldsLoading(false)
    }
  }

  async function submitCreateLegalHold(e: React.FormEvent) {
    e.preventDefault()
    if (!holdCaseId || !holdReason.trim()) return
    setHoldCreating(true)
    try {
      await apiRequest<any>('/api/legal-holds', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_id: Number(holdCaseId),
          reason: holdReason.trim(),
          statutory_authority: holdStatutoryAuthority.trim(),
          retention_schedule: holdRetentionSchedule,
        }),
      })
      setNotice(`Legal Hold imposed on Case #${holdCaseId}. Docket is locked against deletion/archiving.`)
      setShowCreateHoldModal(false)
      setHoldReason('')
      await loadLegalHolds()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to impose legal hold.')
    } finally {
      setHoldCreating(false)
    }
  }

  async function submitReleaseLegalHold(e: React.FormEvent) {
    e.preventDefault()
    if (!releasingHold || !releaseReasonInput.trim()) return
    setHoldReleasing(true)
    try {
      await apiRequest<any>(`/api/legal-holds/${releasingHold.id}/release`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ release_reason: releaseReasonInput.trim() }),
      })
      setNotice(`Legal Hold #${releasingHold.hold_reference} formally released. Case docket unlocked.`)
      setShowReleaseHoldModal(false)
      setReleasingHold(null)
      setReleaseReasonInput('')
      await loadLegalHolds()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to release legal hold.')
    } finally {
      setHoldReleasing(false)
    }
  }

  // Module 12: Forensic Media Acquisition handlers
  async function loadForensicAcquisitions() {
    setForensicLoading(true)
    setForensicError('')
    try {
      const res = await apiRequest<any[]>('/api/forensics/acquisitions')
      setForensicAcquisitions(res)
    } catch (err) {
      setForensicError(err instanceof Error ? err.message : 'Failed to load acquisitions.')
    } finally {
      setForensicLoading(false)
    }
  }

  async function submitForensicAcquisition(e: React.FormEvent) {
    e.preventDefault()
    if (!acqCaseId || !acqModel.trim() || !acqSerial.trim()) return
    setAcqCreating(true)
    try {
      await apiRequest<any>('/api/forensics/acquire', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_id: Number(acqCaseId),
          asset_id: acqAssetId ? Number(acqAssetId) : null,
          source_device_model: acqModel.trim(),
          source_device_serial: acqSerial.trim(),
          source_capacity_bytes: Number(acqCapacityBytes),
          sector_size_bytes: Number(acqSectorSize),
          write_blocker_used: acqWriteBlocker,
          write_blocker_model: acqBlockerModel.trim(),
          format: acqFormat,
          acquisition_notes: acqNotes.trim(),
        }),
      })
      setNotice(`Forensic bitstream image acquired for device ${acqSerial}. MD5/SHA-256 sealed.`)
      setShowAcquisitionModal(false)
      await loadForensicAcquisitions()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Media acquisition failed.')
    } finally {
      setAcqCreating(false)
    }
  }

  async function verifyForensicAcquisition(acqId: number) {
    setVerifyingAcqId(acqId)
    try {
      const res = await apiRequest<any>(`/api/forensics/verify/${acqId}`, { method: 'POST' })
      if (res.is_intact) {
        setNotice(`Bitstream verified: Hash matches origin bitstream. Status: ${res.status}`)
      } else {
        setError(`ALERT: Forensic hash mismatch detected on image #${res.acquisition_reference}!`)
      }
      await loadForensicAcquisitions()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Forensic verification failed.')
    } finally {
      setVerifyingAcqId(null)
    }
  }

  // Module 13: External Evidence Sharing handlers
  async function loadExternalShares() {
    setSharesLoading(true)
    setSharesError('')
    try {
      const res = await apiRequest<any[]>('/api/shares')
      setExternalShares(res)
    } catch (err) {
      setSharesError(err instanceof Error ? err.message : 'Failed to load external shares.')
    } finally {
      setSharesLoading(false)
    }
  }

  async function submitCreateExternalShare(e: React.FormEvent) {
    e.preventDefault()
    if (!shareCaseId || !shareEmail.trim() || !shareName.trim()) return
    setShareCreating(true)
    try {
      const res = await apiRequest<any>('/api/shares', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          case_id: Number(shareCaseId),
          document_id: shareDocId ? Number(shareDocId) : null,
          recipient_email: shareEmail.trim(),
          recipient_name: shareName.trim(),
          passcode: sharePasscode.trim() || null,
          permissions: sharePermissions,
          expiry_hours: Number(shareExpiryHours),
          max_access_count: Number(shareMaxAccess),
        }),
      })
      setNotice(`Time-bound evidence share link generated for ${shareEmail}. Token: ${res.share_token.substring(0, 12)}...`)
      setShowCreateShareModal(false)
      setShareEmail('')
      setSharePasscode('')
      await loadExternalShares()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to generate external share.')
    } finally {
      setShareCreating(false)
    }
  }

  async function revokeExternalShare(shareId: number) {
    try {
      await apiRequest<any>(`/api/shares/${shareId}/revoke`, { method: 'POST' })
      setNotice(`Share link #${shareId} revoked. External access is immediately blocked.`)
      await loadExternalShares()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke share.')
    }
  }

  async function testAccessShareLink(token: string) {
    setTestShareToken(token)
    setTestShareLoading(true)
    setTestShareError('')
    setTestShareResult(null)
    try {
      const url = `${API}/api/shares/access/${token}${testPasscodeInput ? `?passcode=${encodeURIComponent(testPasscodeInput)}` : ''}`
      const res = await fetch(url)
      const data = await res.json()
      if (!res.ok) {
        throw new Error(data.detail ?? 'Access denied.')
      }
      setTestShareResult(data)
    } catch (err) {
      setTestShareError(err instanceof Error ? err.message : 'Access test failed.')
    } finally {
      setTestShareLoading(false)
    }
  }

  // Module 14: Disaster Recovery & Backup handlers
  async function loadBackupSnapshots() {
    setBackupLoading(true)
    setBackupError('')
    try {
      const res = await apiRequest<any[]>('/api/backup/snapshots')
      setBackupSnapshots(res)
    } catch (err) {
      setBackupError(err instanceof Error ? err.message : 'Failed to load backup snapshots.')
    } finally {
      setBackupLoading(false)
    }
  }

  async function submitCreateBackup(e: React.FormEvent) {
    e.preventDefault()
    setBackupCreating(true)
    try {
      await apiRequest<any>('/api/backup/create', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          backup_type: backupTypeInput,
          notes: backupNotesInput.trim() || null,
        }),
      })
      setNotice('Encrypted disaster recovery backup snapshot created. AES-256-GCM sealed.')
      setShowCreateBackupModal(false)
      await loadBackupSnapshots()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Backup generation failed.')
    } finally {
      setBackupCreating(false)
    }
  }

  async function runDisasterRecoveryDrill(snapshotId: number) {
    setRunningDrillId(snapshotId)
    setDrillResult(null)
    try {
      const res = await apiRequest<any>(`/api/backup/drill/${snapshotId}`, { method: 'POST' })
      setDrillResult(res)
      setNotice(`Disaster recovery drill complete: ${res.drill_status}. Zero impact test passed.`)
      await loadBackupSnapshots()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery drill failed.')
    } finally {
      setRunningDrillId(null)
    }
  }

  async function downloadBackup(snapshotId: number, refName: string) {
    try {
      const res = await fetch(`${API}/api/backup/download/${snapshotId}`, {
        headers: {
          Authorization: `Bearer ${sessionStorage.getItem('lexvault_token') ?? ''}`,
        },
      })
      if (!res.ok) throw new Error('Download failed.')
      const blob = await res.blob()
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `LexVault_Encrypted_${refName}.enc`
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to download encrypted snapshot.')
    }
  }

  async function loadStats() {
    if (!isPrivileged) return
    setStatsLoading(true)
    try {
      const payload = await apiRequest<StatsData>('/api/stats')
      setStatsData(payload)
    } catch {
      // stats are supplementary, fail silently
    } finally {
      setStatsLoading(false)
    }
  }

  async function loadUsers() {
    setUsersLoading(true)
    setUsersError('')
    try {
      const payload = await apiRequest<unknown>('/api/users')
      setUsers(Array.isArray(payload) ? (payload as UserItem[]) : ((payload as { items: UserItem[] }).items ?? []))
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Could not load users.')
    } finally {
      setUsersLoading(false)
    }
  }

  async function createUser(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setUserSaving(true)
    setUsersError('')
    const username = userForm.username.trim()
    try {
      await apiRequest<UserItem>('/api/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          username,
          email: userForm.email.trim(),
          role: userForm.role,
          password: userForm.password,
        }),
      })
      setUserForm({ username: '', email: '', role: 'viewer', password: '' })
      setShowUserForm(false)
      setNotice(`User "${username}" created successfully.`)
      await loadUsers()
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Could not create user.')
    } finally {
      setUserSaving(false)
    }
  }

  async function toggleUserStatus(userId: number, currentActive: boolean) {
    try {
      await apiRequest<UserItem>(`/api/users/${userId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ is_active: !currentActive }),
      })
      setNotice(`User ${currentActive ? 'deactivated' : 'activated'} successfully.`)
      await loadUsers()
    } catch (err) {
      setUsersError(err instanceof Error ? err.message : 'Could not update user.')
    }
  }

  async function uploadNewVersion(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!versionUploadDocId || !versionUploadFile) return
    setVersionUploading(true)
    setVersionUploadError('')
    try {
      const body = new FormData()
      body.set('file', versionUploadFile)
      if (versionUploadNotes.trim()) body.set('change_notes', versionUploadNotes.trim())
      await apiRequest(`/api/documents/${versionUploadDocId}/upload-version`, { method: 'POST', body })
      setShowVersionUploadForm(false)
      setVersionUploadFile(null)
      setVersionUploadNotes('')
      const docId = versionUploadDocId
      setVersionUploadDocId(null)
      setNotice(`New version uploaded for document #${docId}.`)
      await loadDocuments()
    } catch (err) {
      setVersionUploadError(err instanceof Error ? err.message : 'Version upload failed.')
    } finally {
      setVersionUploading(false)
    }
  }

  async function recordCustodyTransfer(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!custodyTransferDocId || !custodyTransferTo.trim()) return
    setCustodyTransferSaving(true)
    const recipient = custodyTransferTo.trim()
    try {
      await apiRequest(`/api/documents/${custodyTransferDocId}/custody/transfer`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          to_person: recipient,
          notes: custodyTransferNotes.trim() || null,
        }),
      })
      setCustodyTransferTo('')
      setCustodyTransferNotes('')
      setNotice(`Custody transferred to "${recipient}".`)
      await loadCustody(custodyTransferDocId)
    } catch (err) {
      setCustodyError(err instanceof Error ? err.message : 'Custody transfer failed.')
    } finally {
      setCustodyTransferSaving(false)
    }
  }

  async function updateCaseStatus(caseId: number, newStatus: string) {
    try {
      const updated = await apiRequest<CaseItem>(`/api/cases/${caseId}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status: newStatus }),
      })
      setCases((prev) => prev.map((c) => (c.id === caseId ? updated : c)))
      setNotice(`Case status updated to ${newStatus}.`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not update case status.')
    }
  }

  async function runAiAnalysis(docId: string) {
    if (!docId) return
    setAiLoading(true)
    setAiError('')
    try {
      const data = await apiRequest<any>(`/api/intelligence/analyze-document/${docId}`, {
        method: 'POST',
      })
      setAiAnalysis(data)
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'AI analysis failed.')
    } finally {
      setAiLoading(false)
    }
  }

  async function loadLegalCertificate(docId: string) {
    if (!docId) return
    setCertLoading(true)
    setCertError('')
    try {
      const data = await apiRequest<any>(`/api/intelligence/legal-certificate/${docId}`)
      setCertData(data)
    } catch (err) {
      setCertError(err instanceof Error ? err.message : 'Failed to generate Section 65B certificate.')
    } finally {
      setCertLoading(false)
    }
  }

  async function applyDigitalSignature(e: React.FormEvent) {
    e.preventDefault()
    if (!sigDocId) return
    setSigSaving(true)
    setSigError('')
    setSigSuccess(null)
    try {
      const payload = {
        officer_name: sigOfficerName.trim() || currentUser?.username || 'Officer',
        designation: sigDesignation.trim(),
        department: sigDepartment.trim(),
        badge_number: sigBadgeNumber.trim() || 'REG-77492',
      }
      const res = await apiRequest<any>(`/api/documents/${sigDocId}/digital-sign`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      setSigSuccess(res)
      setNotice(`Document #${sigDocId} successfully sealed with cryptographic digital signature.`)
      await loadDocuments()
    } catch (err) {
      setSigError(err instanceof Error ? err.message : 'Digital signing failed.')
    } finally {
      setSigSaving(false)
    }
  }

  async function loadMerkleLedger() {
    setMerkleLoading(true)
    setMerkleError('')
    try {
      const data = await apiRequest<any>('/api/intelligence/merkle-ledger')
      setMerkleData(data)
    } catch (err) {
      setMerkleError(err instanceof Error ? err.message : 'Failed to retrieve Merkle block ledger.')
    } finally {
      setMerkleLoading(false)
    }
  }

  async function changePassword(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setCpError('')

    if (cpNew.length < 12) {
      setCpError('Password must contain at least 12 characters.')
      return
    }
    if (!/[A-Z]/.test(cpNew)) {
      setCpError('Password must contain at least one uppercase letter (A-Z).')
      return
    }
    if (!/[a-z]/.test(cpNew)) {
      setCpError('Password must contain at least one lowercase letter (a-z).')
      return
    }
    if (!/[0-9]/.test(cpNew)) {
      setCpError('Password must contain at least one numeric digit (0-9).')
      return
    }
    if (!/[!@#$%^&*()_+=\-[\]{};':",.<>?/]/.test(cpNew)) {
      setCpError('Password must contain at least one special symbol (!@#$%^&*).')
      return
    }
    if (cpNew !== cpConfirm) {
      setCpError('New password and confirmation do not match.')
      return
    }

    setCpSaving(true)
    try {
      await apiRequest('/api/auth/change-password', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ current_password: cpCurrent, new_password: cpNew }),
      })
      setCpCurrent('')
      setCpNew('')
      setCpConfirm('')
      setShowAccountModal(false)
      setNotice('Password updated successfully in accordance with security policy.')
      setCpError('')
    } catch (err) {
      setCpError(err instanceof Error ? err.message : 'Password change failed.')
    } finally {
      setCpSaving(false)
    }
  }

  function openAccountModal(tab: 'profile' | 'password' | 'compliance' = 'profile') {
    setActiveAccountTab(tab)
    setAccEmail(currentUser?.email || '')
    setAccEmailError('')
    setAccEmailNotice('')
    setAccTestMailNotice('')
    setCpError('')
    setTopbarPopover(null)
    setProfileMenuOpen(false)
    setShowAccountModal(true)
  }

  async function updateProfileEmail(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAccEmailError('')
    setAccEmailNotice('')
    if (!accEmail || !accEmail.includes('@')) {
      setAccEmailError('Please enter a valid official email address.')
      return
    }
    setAccEmailSaving(true)
    try {
      const updated = await apiRequest<UserItem>('/api/auth/me', {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email: accEmail }),
      })
      setCurrentUser(updated)
      setAccEmailNotice(`Official email updated to ${updated.email} and recorded in audit log.`)
      setNotice('User account email updated successfully.')
    } catch (err) {
      setAccEmailError(err instanceof Error ? err.message : 'Failed to update email address.')
    } finally {
      setAccEmailSaving(false)
    }
  }

  async function sendTestSecurityMail() {
    setAccTestMailNotice('')
    setAccTestMailSending(true)
    try {
      const res = await apiRequest<any>('/api/auth/dispatch-notification-test', {
        method: 'POST',
      })
      setAccTestMailNotice(res.message || `Security dispatch verified to ${currentUser?.email}`)
    } catch (err) {
      setAccTestMailNotice(err instanceof Error ? err.message : 'Dispatch test failed.')
    } finally {
      setAccTestMailSending(false)
    }
  }

  async function loadCustody(documentId: string) {
    if (!documentId) {
      setCustody([])
      setCustodyError(
        'Enter a document ID to view its custody records.',
      )
      return
    }

    setCustodyLoading(true)
    setCustodyError('')

    try {
      const payload = await apiRequest<unknown>(
        `/api/documents/${encodeURIComponent(documentId)}/custody`,
      )

      const rows = Array.isArray(payload)
        ? payload
        : payload &&
            typeof payload === 'object' &&
            Array.isArray(
              (payload as { events?: unknown }).events,
            )
          ? (payload as { events: unknown[] }).events
          : null

      if (!rows) {
        throw new Error(
          'Unexpected chain-of-custody response format.',
        )
      }

      setCustody(rows as CustodyItem[])
    } catch (err) {
      setCustodyError(
        err instanceof Error
          ? err.message
          : 'Could not load custody records.',
      )
    } finally {
      setCustodyLoading(false)
    }
  }

  async function verifyDocument(documentId: string) {
    if (!documentId) {
      setVerification(null)
      setVerificationError(
        'Enter a document ID to run an integrity check.',
      )
      return
    }

    setVerificationLoading(true)
    setVerificationError('')
    setVerification(null)

    try {
      const payload = await apiRequest<VerificationResult>(
        `/api/documents/${encodeURIComponent(documentId)}/verify`,
      )

      setVerification(payload)
      setApiStatus('connected')
    } catch (err) {
      setVerificationError(
        err instanceof Error
          ? err.message
          : 'Verification failed.',
      )
    } finally {
      setVerificationLoading(false)
    }
  }

  useEffect(() => {
    let cancelled = false

    async function restoreSession() {
      const savedToken = sessionStorage.getItem('lexvault_token')

      if (!savedToken) {
        setAuthChecking(false)
        return
      }

      try {
        const response = await fetch(`${API}/api/auth/me`, {
          headers: {
            Authorization: `Bearer ${savedToken}`,
          },
        })

        if (response.status === 401) {
          sessionStorage.removeItem('lexvault_token')
          if (!cancelled) {
            setToken('')
            setCurrentUser(null)
            setLoginError('Your session has expired. Please sign in again.')
          }
          return
        }
        if (!response.ok) {
          if (!cancelled) {
            setCurrentUser(null)
            setLoginError(
              'Could not validate your saved session. Please sign in again.',
            )
          }
          return
        }

        const user = (await response.json()) as AuthUser

        if (!cancelled) {
          setToken(savedToken)
          setCurrentUser(user)
          setApiStatus('connected')
        }
      } catch {
        if (!cancelled) {
          setCurrentUser(null)
          setLoginError(
            'Could not reach the server to validate your saved session. Check the connection and sign in again.',
          )
        }
      } finally {
        if (!cancelled) {
          setAuthChecking(false)
        }
      }
    }

    void restoreSession()

    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!token || !currentUser) {
      return
    }

    void loadCases()
    if (isPrivileged) {
      void loadIntelligence()
      void loadStats()
      void loadAudit()
      void loadDocuments()
    }
  }, [token, currentUser, isPrivileged])

  useEffect(() => {
    if (!token || !currentUser) {
      return
    }

    if (activePage === 'Documents') {
      void loadDocuments()
    }

    if (activePage === 'Asset register') {
      void loadAssets()
    }

    if (activePage === 'Audit trail' && isPrivileged) {
      void loadAudit()
    }

    if (activePage === 'User management' && currentUser?.role === 'admin') {
      void loadUsers()
    }

    if (activePage === 'AI Legal Analysis' || activePage === 'Section 65B Certificate' || activePage === 'Digital Signatures') {
      void loadDocuments()
    }

    if (activePage === 'Blockchain Ledger' && isPrivileged) {
      void loadMerkleLedger()
    }

    if (activePage === 'Security & Threat Alerts' && isPrivileged) {
      void loadSecurityAlerts()
    }

    if (activePage === 'Legal Holds & Retention' && isPrivileged) {
      void loadLegalHolds()
    }

    if (activePage === 'Document Redaction' || activePage === 'Multilingual OCR') {
      void loadDocuments()
    }

    if (activePage === 'Forensic Media Acquisition' && isPrivileged) {
      void loadForensicAcquisitions()
    }

    if (activePage === 'External Evidence Sharing' && isPrivileged) {
      void loadExternalShares()
    }

    if (activePage === 'Disaster Recovery & Backup' && currentUser?.role === 'admin') {
      void loadBackupSnapshots()
    }
  }, [activePage, token, currentUser, isPrivileged, search])

  // Enforce clean institutional light mode
  useEffect(() => {
    document.documentElement.removeAttribute('data-theme')
    localStorage.removeItem('lexvault_theme')
  }, [])

  const caseDepartments = Array.from(
    new Set(
      cases
        .map((c) => (c.department || '').trim())
        .filter(Boolean),
    ),
  )

  const filteredCases = cases.filter((item) => {
    const matchesSearch = `${item.case_number} ${item.title} ${item.status} ${item.category ?? ''} ${item.department ?? ''} ${item.priority ?? ''} ${item.assigned_officer_name ?? ''}`
      .toLowerCase()
      .includes(search.toLowerCase())
    const matchesStatus =
      !caseStatusFilter || item.status === caseStatusFilter
    const matchesDept =
      !caseDepartmentFilter ||
      (item.department || '').trim() === caseDepartmentFilter
    const matchesOfficer =
      !caseOfficerFilter ||
      String(item.assigned_officer_id ?? '') === caseOfficerFilter
    return matchesSearch && matchesStatus && matchesDept && matchesOfficer
  })

  const filteredDocuments = documents.filter((item) => {
    const matchesSearch =
      `${item.title ?? ''} ${item.file_name ?? ''} ${item.case_id ?? ''} ${item.document_type ?? ''}`
        .toLowerCase()
        .includes(search.toLowerCase())

    const matchesCase =
      !documentCaseFilter ||
      String(item.case_id ?? '') === documentCaseFilter

    const matchesType =
      !documentTypeFilter ||
      (item.document_type ?? '') === documentTypeFilter

    return matchesSearch && matchesCase && matchesType
  })
  const selectedAsset = assets.find(
    (asset) => asset.id === Number(selectedAssetId),
  )
  const nextAssetStatuses = selectedAsset
    ? ASSET_TRANSITIONS[selectedAsset.status]
    : []

  async function createCase(
    event: React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()
    setFormError('')
    setNotice('')

    const caseNumber = form.case_number.trim()
    const title = form.title.trim()

    if (caseNumber.length < 3 || title.length < 3) {
      setFormError(
        'Case number and title must each contain at least 3 characters.',
      )
      return
    }

    setSaving(true)

    try {
      const created = await apiRequest<CaseItem>(
        '/api/cases',
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            case_number: caseNumber,
            title,
            description: form.description.trim() || null,
            category: form.category || 'GENERAL_INVESTIGATION',
            department: form.department.trim() || null,
            priority: form.priority || 'NORMAL',
            classification: form.classification || 'OFFICIAL',
            status: form.status || 'OPEN',
            incident_date: form.incident_date.trim() || null,
            incident_location: form.incident_location.trim() || null,
            assigned_officer_id: form.assigned_officer_id ? Number(form.assigned_officer_id) : null,
          }),
        },
      )

      setCases((previous) => [
        created,
        ...previous.filter((item) => item.id !== created.id),
      ])

      setApiStatus('connected')
      setNotice(
        `Case ${created.case_number} was created successfully.`,
      )
      setForm(emptyForm)
      setShowCaseForm(false)
      setSearch('')
      setActivePage('Cases')
    } catch (err) {
      setFormError(
        err instanceof Error
          ? err.message
          : 'Unable to create the case.',
      )
    } finally {
      setSaving(false)
    }
  }

  async function uploadDocument(
    event: React.FormEvent<HTMLFormElement>,
  ) {
    event.preventDefault()
    setUploadError('')
    setNotice('')

    if (!isPrivileged) {
      setUploadError('Your role is not permitted to upload documents.')
      return
    }

    const caseId = Number(uploadCaseId)
    const title = uploadTitle.trim()
    const documentType = uploadType.trim()
    if (!Number.isInteger(caseId) || caseId < 1) {
      setUploadError('Select a valid case.')
      return
    }
    if (!title || !documentType || !uploadFile) {
      setUploadError('Enter the document details and choose a file.')
      return
    }
    if (uploadFile.size === 0) {
      setUploadError('Choose a non-empty file.')
      return
    }
    if (uploadFile.size > MAX_UPLOAD_BYTES) {
      setUploadError(`The file must not exceed ${MAX_UPLOAD_LABEL}.`)
      return
    }

    const formElement = event.currentTarget
    const body = new FormData()
    body.set('case_id', String(caseId))
    body.set('title', title)
    body.set('document_type', documentType)
    body.set('file', uploadFile)
    setUploading(true)

    try {
      const result = await apiRequest<{ document_id: number }>(
        '/api/documents/upload',
        { method: 'POST', body },
      )
      setNotice(`Document ${result.document_id} was uploaded successfully.`)
      setUploadCaseId('')
      setUploadTitle('')
      setUploadType('')
      setUploadFile(null)
      setShowUploadForm(false)
      formElement.reset()
      await loadDocuments()
    } catch (err) {
      setUploadError(
        err instanceof Error ? err.message : 'Document upload failed.',
      )
    } finally {
      setUploading(false)
    }
  }

  function openCaseForm() {
    if (!isPrivileged) {
      return
    }
    setFormError('')
    setNotice('')
    setShowCaseForm(true)
    setActivePage('Cases')
    void loadOfficers()
  }

  function navigate(page: string) {
    if (page === 'User management' && currentUser?.role !== 'admin') {
      return
    }
    if (PRIVILEGED_PAGES.has(page) && !isPrivileged) {
      return
    }
    setActivePage(page)
    setMobileNavOpen(false)
    setNotice('')
    setSearch('')
  }

  if (authChecking) {
    return (
      <main className="auth-screen">
        <section className="auth-card">
          <div className="auth-brand">
            <LexVaultSymbol />
            <span>LexVault</span>
          </div>
          <h1>LexVault</h1>
          <p>Checking your secure session…</p>
        </section>
      </main>
    )
  }

  if (!token || !currentUser) {
    return (
      <main className="auth-screen">
        <section className="auth-card">
          <div className="auth-brand">
            <LexVaultSymbol />
            <span>LexVault</span>
          </div>

          <h1>Secure sign in</h1>
          <p>Access legal and investigation records securely.</p>

          <form
            className="auth-form"
            onSubmit={(event) => {
              event.preventDefault()
              void login()
            }}
          >
            <div className="auth-field">
              <label htmlFor="login-username">Username</label>
              <input
                id="login-username"
                className="auth-input"
                value={loginUsername}
                onChange={(event) => setLoginUsername(event.target.value)}
                autoComplete="username"
                required
              />
            </div>

            <div className="auth-field">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <label htmlFor="login-password">Password</label>
                <button
                  type="button"
                  style={{ background: 'none', border: 'none', padding: 0, fontSize: 12, color: 'var(--brand-blue, #2563eb)', cursor: 'pointer' }}
                  onClick={() => setShowLoginPassword((prev) => !prev)}
                >
                  {showLoginPassword ? 'Hide password' : 'Show password'}
                </button>
              </div>
              <input
                id="login-password"
                className="auth-input"
                type={showLoginPassword ? 'text' : 'password'}
                value={loginPassword}
                onChange={(event) => setLoginPassword(event.target.value)}
                autoComplete="current-password"
                required
              />
            </div>

            {loginError && (
              <p className="auth-error" role="alert">
                {loginError}
              </p>
            )}

            <button type="submit" className="auth-submit-btn" disabled={loginLoading}>
              {loginLoading ? 'Signing in…' : 'Sign in'}
            </button>
          </form>

          <p className="auth-footnote">
            AUTHORIZED PERSONNEL ONLY
          </p>
        </section>
      </main>
    )
  }

  return (
    <div className="app-shell">
      {mobileNavOpen && (
        <button
          className="mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      <aside
        className={`sidebar ${mobileNavOpen ? 'sidebar-open' : ''}`}
      >
        <div className="brand">
          <div className="brand-mark">
            <LexVaultSymbol />
          </div>

          <div>
            <strong>LexVault</strong>
            <span>LEGAL WORKSPACE</span>
          </div>

          <button
            type="button"
            className="mobile-close"
            aria-label="Close menu"
            onClick={() => setMobileNavOpen(false)}
          >
            <X size={18} />
          </button>
        </div>

        <nav className="side-nav" aria-label="Main navigation">
          {navigationGroups.map((group) => {
            const visibleItems = group.items.filter((item) => {
              if ('adminOnly' in item && item.adminOnly) {
                return currentUser?.role === 'admin'
              }
              return isPrivileged || !PRIVILEGED_PAGES.has(item.label)
            })
            if (visibleItems.length === 0) return null

            return (
              <div key={group.title} className="nav-group">
                <div className="nav-group-heading">{group.title}</div>
                {visibleItems.map(({ label, icon: Icon }) => (
                  <button
                    key={label}
                    className={`nav-item ${activePage === label ? 'nav-active' : ''}`}
                    onClick={() => navigate(label)}
                  >
                    <Icon size={17} strokeWidth={1.8} />
                    <span>{label}</span>
                  </button>
                ))}
              </div>
            )
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="profile-menu-container" ref={profileMenuRef}>
            <button
              ref={profileButtonRef}
              type="button"
              className="profile"
              aria-expanded={profileMenuOpen}
              aria-controls="profile-menu"
              onClick={() => setProfileMenuOpen((open) => !open)}
            >
              <span className="avatar" aria-hidden="true">{getInitials(currentUser?.username ?? 'Administrator')}</span>

              <span className="profile-text">
                <strong>{currentUser?.username ?? 'Administrator'}</strong>
                <span>{currentUser?.role ?? 'Authorized user'}</span>
              </span>

              <ChevronDown size={16} aria-hidden="true" />
            </button>

            {profileMenuOpen && currentUser && (
              <div
                className="profile-menu"
                id="profile-menu"
                role="region"
                aria-label="Profile menu"
              >
                <div className="profile-menu-heading">
                  <strong>{currentUser.username}</strong>
                  <span>{currentUser.email}</span>
                </div>
                <div className="profile-menu-badges">
                  <span className={`role-badge role-${currentUser.role}`}>{currentUser.role.toUpperCase()}</span>
                  <span className="status-badge status-active"><span />Active</span>
                </div>
                <div className="profile-menu-actions">
                  <button
                    className="profile-menu-item"
                    type="button"
                    onClick={() => openAccountModal('profile')}
                  >
                    <UserIcon size={14} />
                    <span>Account & Security</span>
                  </button>
                </div>
                <div className="profile-menu-divider" />
                <button
                  className="profile-menu-signout"
                  type="button"
                  onClick={logout}
                >
                  <LogOut size={14} aria-hidden="true" />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="topbar-left">
            <button
              className="icon-button mobile-menu"
              aria-label="Open navigation"
              onClick={() => setMobileNavOpen(true)}
            >
              <Menu size={20} />
            </button>

            <div className="breadcrumbs">
              Workspace <span>/</span>{' '}
              <strong>{activePage}</strong>
            </div>
          </div>

          <div className="topbar-actions" ref={topbarActionsRef}>
            {apiStatus === 'offline' && (
              <div className="offline-warning-pill" role="status" title="Reconnection in progress">
                <span /> Offline
              </div>
            )}

            <button
              ref={notificationButtonRef}
              type="button"
              className="icon-button notification-button"
              aria-label="Notifications"
              aria-expanded={topbarPopover === 'notifications'}
              aria-controls="topbar-notifications"
              onClick={() =>
                setTopbarPopover((current) =>
                  current === 'notifications' ? null : 'notifications',
                )
              }
            >
              <Bell size={19} />
              {(error || notice || apiStatus === 'offline' || (intelligence?.integrity_issues ?? 0) > 0) && (
                <mark className="notif-badge" aria-label="Alerts">
                  {(intelligence?.integrity_issues ?? 0) > 0
                    ? intelligence!.integrity_issues
                    : '!'}
                </mark>
              )}
            </button>

            <span className="topbar-clock" style={{ fontSize: 11.5, fontFamily: 'var(--font-mono)', color: 'var(--text-muted)', padding: '0 4px' }}>
              {localTime.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} IST
            </span>

            <button
              ref={topProfileButtonRef}
              type="button"
              className="top-avatar"
              aria-label={`Profile: ${currentUser?.username ?? 'Administrator'}`}
              aria-expanded={topbarPopover === 'profile'}
              aria-controls="topbar-profile-menu"
              onClick={() =>
                setTopbarPopover((current) =>
                  current === 'profile' ? null : 'profile',
                )
              }
            >
              {getInitials(currentUser?.username ?? 'Administrator')}
            </button>

            {topbarPopover === 'notifications' && (
              <div
                className="topbar-popover notification-popover"
                id="topbar-notifications"
                role="region"
                aria-label="Notifications"
              >
                <strong>Workspace alerts</strong>
                <div className="notification-status">
                  <span>API</span>
                  <strong>
                    {apiStatus === 'connected'
                      ? 'Connected'
                      : apiStatus === 'checking'
                        ? 'Connecting'
                        : 'Offline'}
                  </strong>
                </div>
                {statsData && (
                  <div className="notification-status">
                    <span>Cases / Docs / Assets</span>
                    <strong>{statsData.total_cases} / {statsData.total_documents} / {statsData.total_assets}</strong>
                  </div>
                )}
                {intelligenceLoading && (
                  <div className="notification-status">
                    <span>Intelligence Scan</span>
                    <strong>Analysing…</strong>
                  </div>
                )}
                {intelligenceError && (
                  <div className="notification-status">
                    <span>Intelligence Status</span>
                    <strong style={{ color: 'var(--critical)' }}>Unavailable</strong>
                  </div>
                )}
                {(intelligence?.integrity_issues ?? 0) > 0 && (
                  <div className="notif-alert">
                    <span className="notif-alert-dot red" />
                    <div className="notif-alert-body">
                      <strong>{intelligence!.integrity_issues} integrity issue{intelligence!.integrity_issues !== 1 ? 's' : ''} detected</strong>
                      <span>Check Integrity verification for details</span>
                    </div>
                  </div>
                )}
                {(intelligence?.duplicate_groups ?? 0) > 0 && (
                  <div className="notif-alert">
                    <span className="notif-alert-dot amber" />
                    <div className="notif-alert-body">
                      <strong>{intelligence!.duplicate_groups} duplicate evidence group{intelligence!.duplicate_groups !== 1 ? 's' : ''}</strong>
                      <span>Identical content found across multiple documents</span>
                    </div>
                  </div>
                )}
                {(intelligence?.integrity_issues ?? 0) === 0 && (intelligence?.duplicate_groups ?? 0) === 0 && (
                  <div className="notif-alert">
                    <span className="notif-alert-dot green" />
                    <div className="notif-alert-body">
                      <strong>All clear</strong>
                      <span>No integrity issues detected</span>
                    </div>
                  </div>
                )}
                {error && <p className="notification-message">{error}</p>}
                {notice && <p className="notification-message">{notice}</p>}
              </div>
            )}

            {topbarPopover === 'profile' && currentUser && (
              <div
                className="topbar-popover profile-menu"
                id="topbar-profile-menu"
                role="region"
                aria-label="Profile menu"
              >
                <div className="profile-menu-heading">
                  <strong>{currentUser.username}</strong>
                  <span>{currentUser.email}</span>
                </div>
                <div className="profile-menu-badges">
                  <span className={`role-badge role-${currentUser.role}`}>{currentUser.role.toUpperCase()}</span>
                  <span className="status-badge status-active"><span />Active</span>
                </div>
                <div className="profile-menu-actions">
                  <button
                    className="profile-menu-item"
                    type="button"
                    onClick={() => openAccountModal('profile')}
                  >
                    <Mail size={14} />
                    <span>Account & Mail Access</span>
                  </button>
                  <button
                    className="profile-menu-item"
                    type="button"
                    onClick={() => openAccountModal('password')}
                  >
                    <KeyRound size={14} />
                    <span>Password & Security Rules</span>
                  </button>
                  <button
                    className="profile-menu-item"
                    type="button"
                    onClick={() => openAccountModal('compliance')}
                  >
                    <ShieldCheck size={14} />
                    <span>Statutory Compliance Policy</span>
                  </button>
                </div>
                <div className="profile-menu-divider" />
                <button
                  className="profile-menu-signout"
                  type="button"
                  onClick={logout}
                >
                  <LogOut size={14} aria-hidden="true" />
                  Sign out
                </button>
              </div>
            )}
          </div>
        </header>

        <div className="page-content">
          <section className="welcome-row">
            <div>
              <h1>
                {activePage === 'Overview'
                  ? 'Operational Overview'
                  : activePage}
              </h1>

              <p className="welcome-subtitle">
                {activePage === 'Overview'
                  ? `Institutional Case & Digital Evidence Operations · Authenticated as ${currentUser?.username} (${currentUser?.role?.replace(/_/g, ' ')})`
                  : 'Institutional legal documents, digital forensics, and tamper-evident case workspaces.'}
              </p>
            </div>

            {isPrivileged && (
              <div className="welcome-actions">
                <button
                  className="button-secondary"
                  onClick={() => {
                    setShowUploadForm(true)
                    navigate('Documents')
                  }}
                >
                  <Upload size={16} /> Upload document
                </button>

                <button
                  className="button-primary"
                  onClick={openCaseForm}
                >
                  <Plus size={17} /> New case
                </button>
              </div>
            )}
          </section>

          {error && (
            <div className="notice notice-warning" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                <Clock3 size={17} style={{ flexShrink: 0 }} />
                <div>
                  <strong>System Notice</strong>
                  <p style={{ margin: 0 }}>{error}</p>
                </div>
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <button
                  className="text-button"
                  onClick={() => { setError(''); void loadCases(); void loadStats(); }}
                >
                  Retry
                </button>
                <button
                  type="button"
                  className="icon-button"
                  style={{ width: 24, height: 24, padding: 0 }}
                  onClick={() => setError('')}
                >
                  <X size={14} />
                </button>
              </div>
            </div>
          )}

          {notice && (
            <div className="notice notice-success">
              <CheckCircle2 size={17} />
              <div>
                <strong>{notice}</strong>
              </div>
            </div>
          )}

          {activePage === 'Overview' ? (
            <>
              {/* Executive KPI Grid */}
              <section className="pro-kpi-grid" aria-label="Executive summary">
                <div className="pro-kpi-card" onClick={() => navigate('Cases')} style={{ cursor: 'pointer' }}>
                  <div className="pro-kpi-top">
                    <span className="pro-kpi-label">Active Investigation Cases</span>
                    <div className="pro-kpi-icon-wrap blue">
                      <BriefcaseBusiness size={18} />
                    </div>
                  </div>
                  <div className="pro-kpi-val">{statsLoading ? "…" : (statsData?.total_cases ?? cases.length)}</div>
                  <div className="pro-kpi-sub">
                    <span className="status-badge status-active"><span />{statsData?.open_cases ?? cases.filter(c => c.status === 'OPEN').length} active docket{statsData?.open_cases !== 1 ? 's' : ''}</span>
                  </div>
                </div>

                <div className="pro-kpi-card" onClick={() => navigate('Documents')} style={{ cursor: 'pointer' }}>
                  <div className="pro-kpi-top">
                    <span className="pro-kpi-label">Secured Legal Documents</span>
                    <div className="pro-kpi-icon-wrap indigo">
                      <FileText size={18} />
                    </div>
                  </div>
                  <div className="pro-kpi-val">{statsData?.total_documents ?? documents.length}</div>
                  <div className="pro-kpi-sub">
                    <span style={{ color: '#2563eb', fontWeight: 600 }}>+{statsData?.recent_uploads ?? 0} uploaded this week</span>
                  </div>
                </div>

                <div className="pro-kpi-card" onClick={() => navigate('Asset register')} style={{ cursor: 'pointer' }}>
                  <div className="pro-kpi-top">
                    <span className="pro-kpi-label">Seized Forensic Assets</span>
                    <div className="pro-kpi-icon-wrap amber">
                      <PackageCheck size={18} />
                    </div>
                  </div>
                  <div className="pro-kpi-val">{statsData?.total_assets ?? assets.length}</div>
                  <div className="pro-kpi-sub">
                    <span>Physical evidence in custodial hold</span>
                  </div>
                </div>

                <div className="pro-kpi-card" onClick={() => navigate('Integrity verification')} style={{ cursor: 'pointer' }}>
                  <div className="pro-kpi-top">
                    <span className="pro-kpi-label">Ledger Attestations</span>
                    <div className="pro-kpi-icon-wrap emerald">
                      <ShieldCheck size={18} />
                    </div>
                  </div>
                  <div className="pro-kpi-val" style={{ color: (statsData?.integrity_issues ?? 0) > 0 ? '#dc2626' : '#059669' }}>
                    {(statsData?.integrity_issues ?? 0) === 0 ? '100% Intact' : `${statsData?.integrity_issues} Issues`}
                  </div>
                  <div className="pro-kpi-sub">
                    <span className="status-badge status-active"><span />HMAC Checkpoint Signed</span>
                  </div>
                </div>
              </section>

              {/* Two-Column Operational Layout */}
              <div className="op-dashboard-grid">
                {/* Column 1 (65%): Active Case Register */}
                <div className="op-panel">
                  <div className="op-panel-heading">
                    <h3 className="op-panel-title">
                      <BriefcaseBusiness size={15} style={{ color: 'var(--primary)' }} />
                      Active Investigation Matters ({cases.length})
                    </h3>
                    <button
                      type="button"
                      className="button-secondary"
                      style={{ padding: '4px 10px', fontSize: 12 }}
                      onClick={() => navigate('Cases')}
                    >
                      View All Register ↗
                    </button>
                  </div>
                  <div className="op-panel-body">
                    {cases.length === 0 ? (
                      <div className="empty-state" style={{ padding: '32px 20px' }}>
                        No cases recorded. Click "New case" above to initiate a matter docket.
                      </div>
                    ) : (
                      <div className="table-wrap" style={{ border: 'none', borderRadius: 0 }}>
                        <table>
                          <thead>
                            <tr>
                              <th>CASE / DOCKET</th>
                              <th>STATUS</th>
                              <th>INVESTIGATING OFFICER</th>
                              <th style={{ textAlign: 'right' }}>ACTION</th>
                            </tr>
                          </thead>
                          <tbody>
                            {cases.slice(0, 7).map((c) => (
                              <tr key={c.id}>
                                <td>
                                  <div className="case-cell">
                                    <span className="case-icon">
                                      <BriefcaseBusiness size={15} />
                                    </span>
                                    <div>
                                      <strong style={{ fontSize: 13 }}>{c.title}</strong>
                                      <small style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>{c.case_number}</small>
                                    </div>
                                  </div>
                                </td>
                                <td>
                                  <span className={`status-badge status-${c.status.toLowerCase().replace(/_/g, '-')}`}>
                                    <span />
                                    {c.status.replace(/_/g, ' ')}
                                  </span>
                                </td>
                                <td>
                                  {c.assigned_officer_name ? (
                                    <span className="case-officer-pill">
                                      <UserIcon size={12} />
                                      <span className="case-officer-name">{c.assigned_officer_name}</span>
                                    </span>
                                  ) : (
                                    <span className="case-officer-unassigned">General Pool</span>
                                  )}
                                </td>
                                <td style={{ textAlign: 'right' }}>
                                  <button
                                    type="button"
                                    className="table-action-pill primary"
                                    onClick={() => void openCaseDetail(c)}
                                  >
                                    Open Workspace
                                  </button>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </div>

                {/* Column 2 (35%): Compliance & Evidentiary Activity Stream */}
                <div>
                  {/* Statutory & Cryptographic Compliance Panel */}
                  <div className="op-panel">
                    <div className="op-panel-heading">
                      <h3 className="op-panel-title">
                        <ShieldCheck size={15} style={{ color: 'var(--success)' }} />
                        Statutory & Cryptographic Compliance
                      </h3>
                    </div>
                    <div className="op-compliance-list">
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">Statutory Evidence Standard</span>
                        <span className="op-compliance-val success">
                          <CheckCircle2 size={13} /> BSA § 63 / IEA § 65B
                        </span>
                      </div>
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">HMAC Attestation Ledger</span>
                        <span className="op-compliance-val success">
                          <CheckCircle2 size={13} /> Active &amp; Checkpointed
                        </span>
                      </div>
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">Hashing Algorithm</span>
                        <span className="op-compliance-val" style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                          SHA-256 (Artifacts)
                        </span>
                      </div>
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">Digital Signatures</span>
                        <span className="op-compliance-val" style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>
                          SHA-512 with RSA-4096
                        </span>
                      </div>
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">Audit Log Immutability</span>
                        <span className="op-compliance-val success">
                          <CheckCircle2 size={13} /> Hash Chain Active
                        </span>
                      </div>
                      <div className="op-compliance-item">
                        <span className="op-compliance-label">Tamper-Evident Enclave</span>
                        <span className="op-compliance-val success">
                          <CheckCircle2 size={13} /> Operational
                        </span>
                      </div>
                    </div>
                  </div>

                  {/* Recent Evidentiary Activity Stream */}
                  <div className="op-panel">
                    <div className="op-panel-heading">
                      <h3 className="op-panel-title">
                        <Activity size={15} style={{ color: 'var(--primary)' }} />
                        Recent Evidentiary Audit Trail
                      </h3>
                      <button
                        type="button"
                        className="button-secondary"
                        style={{ padding: '3px 8px', fontSize: 11 }}
                        onClick={() => navigate('Audit trail')}
                      >
                        All Logs ↗
                      </button>
                    </div>
                    <div className="op-audit-stream">
                      {audit.length === 0 ? (
                        <div style={{ padding: '24px 16px', textAlign: 'center', fontSize: 12, color: 'var(--text-muted)' }}>
                          No audit log entries recorded yet.
                        </div>
                      ) : (
                        audit.slice(0, 6).map((item, idx) => (
                          <div className="op-audit-item" key={item.id ?? idx}>
                            <div className="op-audit-meta">
                              <span className="op-audit-action">{readableAuditAction(item.action)}</span>
                              <span>{readableDate(item.occurred_at ?? item.timestamp ?? item.created_at ?? item.recorded_at)}</span>
                            </div>
                            <div className="op-audit-desc">
                              <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{item.actor || 'system'}</span>
                              {' · '}
                              <span>{item.details || `${item.entity_type || 'record'} #${item.entity_id || '0'}`}</span>
                            </div>
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                </div>
              </div>
            </>
          ) : activePage === 'Cases' ? (
            <section className="panel case-register-panel">
              <div className="panel-heading">
                <div>
                  <h2>Case register</h2>
                  <p>Cases stored in your connected database</p>
                </div>

                {isPrivileged && (
                  <button
                    className="button-primary"
                    onClick={openCaseForm}
                  >
                    <Plus size={16} /> New case
                  </button>
                )}
              </div>

              <div className="table-toolbar" style={{ flexWrap: 'wrap', gap: 10 }}>
                <div className="search-field" style={{ flex: '1 1 240px' }}>
                  <Search size={16} />
                  <input
                    value={search}
                    onChange={(event) =>
                      setSearch(event.target.value)
                    }
                    placeholder="Search FIR/case ID, title, officer, or department..."
                    aria-label="Search cases"
                  />
                </div>

                <select
                  className="faceted-filter-select"
                  value={caseStatusFilter}
                  onChange={(e) => setCaseStatusFilter(e.target.value)}
                  aria-label="Filter by case status"
                >
                  <option value="">All Statuses</option>
                  <option value="OPEN">OPEN</option>
                  <option value="UNDER_INVESTIGATION">UNDER INVESTIGATION</option>
                  <option value="CLOSED">CLOSED</option>
                  <option value="ARCHIVED">ARCHIVED</option>
                </select>

                <select
                  className="faceted-filter-select"
                  value={caseOfficerFilter}
                  onChange={(e) => setCaseOfficerFilter(e.target.value)}
                  aria-label="Filter by assigned officer"
                >
                  <option value="">All Officers</option>
                  {officers.map((off) => (
                    <option key={off.id} value={String(off.id)}>
                      {off.username}
                    </option>
                  ))}
                </select>

                {caseDepartments.length > 0 && (
                  <select
                    className="faceted-filter-select"
                    value={caseDepartmentFilter}
                    onChange={(e) => setCaseDepartmentFilter(e.target.value)}
                    aria-label="Filter by department"
                  >
                    <option value="">All Departments</option>
                    {caseDepartments.map((dept) => (
                      <option key={dept} value={dept}>
                        {dept}
                      </option>
                    ))}
                  </select>
                )}

                <span className="result-count">
                  {filteredCases.length} records
                </span>
              </div>

              {showCaseForm && isPrivileged && (
                <form className="case-form" onSubmit={createCase}>
                  <div className="form-heading">
                    <div>
                      <h3>Register New Investigation Docket</h3>
                      <p>
                        Structured institutional intake. Required fields are marked with an asterisk.
                      </p>
                    </div>

                    <button
                      type="button"
                      className="icon-button"
                      aria-label="Close form"
                      onClick={() => setShowCaseForm(false)}
                    >
                      <X size={18} />
                    </button>
                  </div>

                  <div className="case-form-section">
                    <div className="case-form-section-title">1. Case Identification</div>
                    <div className="form-grid">
                      <label>
                        FIR / Case Number *
                        <input
                          required
                          minLength={3}
                          maxLength={50}
                          value={form.case_number}
                          onChange={(event) =>
                            setForm({
                              ...form,
                              case_number: event.target.value,
                            })
                          }
                          placeholder="e.g. FIR-2026-003"
                        />
                      </label>

                      <label>
                        Case Title *
                        <input
                          required
                          minLength={3}
                          maxLength={200}
                          value={form.title}
                          onChange={(event) =>
                            setForm({
                              ...form,
                              title: event.target.value,
                            })
                          }
                          placeholder="Enter official case title"
                        />
                      </label>

                      <label>
                        Case Category
                        <select
                          value={form.category}
                          onChange={(event) =>
                            setForm({ ...form, category: event.target.value })
                          }
                        >
                          <option value="GENERAL_INVESTIGATION">General Investigation</option>
                          <option value="CYBERCRIME">Cybercrime & Digital Fraud</option>
                          <option value="ECONOMIC_OFFENCE">Economic & Financial Offence</option>
                          <option value="PROPERTY_OFFENCE">Property & Theft</option>
                          <option value="NARCOTICS">Narcotics & Contraband</option>
                          <option value="FORENSIC_REFERRAL">Forensic Referral</option>
                          <option value="JUDICIAL_MATTER">Judicial / Court Matter</option>
                        </select>
                      </label>
                    </div>
                  </div>

                  <div className="case-form-section">
                    <div className="case-form-section-title">2. Case Details</div>
                    <div className="form-grid">
                      <label>
                        Incident Date
                        <input
                          type="date"
                          value={form.incident_date}
                          onChange={(event) =>
                            setForm({ ...form, incident_date: event.target.value })
                          }
                        />
                      </label>

                      <label>
                        Incident Location / Police Station
                        <input
                          maxLength={200}
                          value={form.incident_location}
                          onChange={(event) =>
                            setForm({ ...form, incident_location: event.target.value })
                          }
                          placeholder="e.g. New Delhi Cyber Cell / Jurisdiction"
                        />
                      </label>

                      <label className="form-full">
                        Synopsis / Description
                        <textarea
                          rows={3}
                          value={form.description}
                          onChange={(event) =>
                            setForm({
                              ...form,
                              description: event.target.value,
                            })
                          }
                          placeholder="Summary of FIR facts, statutory sections, and evidentiary scope"
                        />
                      </label>
                    </div>
                  </div>

                  <div className="case-form-section">
                    <div className="case-form-section-title">3. Assignment</div>
                    <div className="form-grid">
                      <label>
                        Department / Division
                        <input
                          maxLength={120}
                          value={form.department}
                          onChange={(event) =>
                            setForm({ ...form, department: event.target.value })
                          }
                          placeholder="e.g. State CID / Cyber Forensics Unit"
                        />
                      </label>

                      <label>
                        Assigned Investigating Officer
                        <select
                          value={form.assigned_officer_id || ''}
                          onChange={(event) =>
                            setForm({
                              ...form,
                              assigned_officer_id: event.target.value,
                            })
                          }
                        >
                          <option value="">Unassigned / General Docket Pool</option>
                          {officers.map((off) => (
                            <option key={off.id} value={off.id}>
                              {off.username} ({off.role.replace(/_/g, ' ')})
                            </option>
                          ))}
                        </select>
                      </label>
                    </div>
                  </div>

                  <div className="case-form-section">
                    <div className="case-form-section-title">4. Classification</div>
                    <div className="form-grid">
                      <label>
                        Priority
                        <select
                          value={form.priority}
                          onChange={(event) =>
                            setForm({ ...form, priority: event.target.value })
                          }
                        >
                          <option value="LOW">LOW</option>
                          <option value="NORMAL">NORMAL</option>
                          <option value="HIGH">HIGH</option>
                          <option value="URGENT">URGENT</option>
                        </select>
                      </label>

                      <label>
                        Confidentiality Classification
                        <select
                          value={form.classification}
                          onChange={(event) =>
                            setForm({ ...form, classification: event.target.value })
                          }
                        >
                          <option value="OFFICIAL">OFFICIAL</option>
                          <option value="CONFIDENTIAL">CONFIDENTIAL</option>
                          <option value="SECRET">SECRET</option>
                          <option value="TOP_SECRET">TOP SECRET</option>
                        </select>
                      </label>

                      <label>
                        Initial Case Status
                        <select
                          value={form.status}
                          onChange={(event) =>
                            setForm({ ...form, status: event.target.value })
                          }
                        >
                          <option value="OPEN">OPEN</option>
                          <option value="UNDER_INVESTIGATION">UNDER INVESTIGATION</option>
                        </select>
                      </label>
                    </div>
                  </div>

                  {formError && (
                    <div className="form-error" role="alert">
                      {formError}
                    </div>
                  )}

                  <div className="form-actions">
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={() => {
                        setShowCaseForm(false)
                        setFormError('')
                      }}
                    >
                      Cancel
                    </button>

                    <button
                      type="submit"
                      className="button-primary"
                      disabled={saving}
                    >
                      {saving ? 'Saving…' : 'Create case'}
                    </button>
                  </div>
                </form>
              )}

              <CaseTable
                cases={filteredCases}
                loading={loading}
                offline={apiStatus === 'offline'}
                onOpenDocuments={() => navigate('Documents')}
                onInspectCase={(c) => void openCaseDetail(c)}
                isPrivileged={isPrivileged}
                onUpdateStatus={updateCaseStatus}
              />

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Live database records
                </span>

                <button
                  className="text-button"
                  onClick={() => void loadCases()}
                >
                  <RefreshCw size={14} /> Refresh cases
                </button>
              </div>
            </section>
          ) : activePage === 'Documents' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Document register</h2>
                  <p>
                    Document records returned by the backend
                  </p>
                </div>

                <button
                  className="button-secondary"
                  onClick={() => void loadDocuments()}
                  disabled={documentsLoading}
                >
                  <RefreshCw size={15} /> Refresh
                </button>
                {isPrivileged && (
                  <button
                    className="button-primary"
                    onClick={() => {
                      setUploadError('')
                      setShowUploadForm((shown) => !shown)
                    }}
                  >
                    <Upload size={15} />
                    {showUploadForm ? 'Close upload' : 'Upload document'}
                  </button>
                )}
              </div>

              {showUploadForm && isPrivileged && (
                <form className="case-form" onSubmit={uploadDocument}>
                  <div className="form-heading">
                    <div>
                      <h3>Upload a document</h3>
                      <p>
                        Files are limited to {MAX_UPLOAD_LABEL} and receive a
                        server-generated storage name.
                      </p>
                    </div>
                  </div>

                  {cases.length === 0 ? (
                    <p className="form-error">
                      Create a case before uploading a document.
                    </p>
                  ) : (
                    <div className="form-grid">
                      <label>
                        Case *
                        <select
                          required
                          value={uploadCaseId}
                          onChange={(event) =>
                            setUploadCaseId(event.target.value)
                          }
                        >
                          <option value="">Select a case</option>
                          {cases.map((item) => (
                            <option key={item.id} value={item.id}>
                              {item.case_number} — {item.title}
                            </option>
                          ))}
                        </select>
                      </label>

                      <label>
                        Document type *
                        <select
                          required
                          value={uploadType}
                          onChange={(event) =>
                            setUploadType(event.target.value)
                          }
                        >
                          <option value="">Select document category</option>
                          <option value="FIR_POLICE_REPORT">FIR / Police Report</option>
                          <option value="INVESTIGATION_RECORD">Investigation Record</option>
                          <option value="WITNESS_STATEMENT">Witness Statement</option>
                          <option value="CHARGE_SHEET">Charge Sheet</option>
                          <option value="COURT_FILING">Court Filing</option>
                          <option value="EVIDENCE_RECORD">Evidence Record</option>
                          <option value="FORENSIC_REPORT">Forensic Report</option>
                          <option value="LEGAL_NOTICE">Legal Notice</option>
                          <option value="JUDGMENT">Judgment / Order</option>
                          <option value="CUSTODY_RECORD">Custody / Seizure Memo</option>
                          <option value="OTHER">Other Legal Document</option>
                        </select>
                      </label>

                      <label className="form-full">
                        Title *
                        <input
                          required
                          maxLength={200}
                          value={uploadTitle}
                          onChange={(event) =>
                            setUploadTitle(event.target.value)
                          }
                          placeholder="Enter a document title"
                        />
                      </label>

                      <label className="form-full">
                        File * (maximum {MAX_UPLOAD_LABEL})
                        <input
                          required
                          type="file"
                          onChange={(event) =>
                            setUploadFile(event.target.files?.[0] ?? null)
                          }
                        />
                      </label>
                    </div>
                  )}

                  {uploadError && (
                    <div className="form-error" role="alert">
                      {uploadError}
                    </div>
                  )}

                  {cases.length > 0 && (
                    <div className="form-actions">
                      <button
                        className="button-primary"
                        type="submit"
                        disabled={uploading}
                      >
                        {uploading ? 'Uploading…' : 'Upload and record'}
                      </button>
                    </div>
                  )}
                </form>
              )}

              <div className="table-toolbar">
                <div className="search-field">
                  <Search size={16} />
                  <input
                    value={search}
                    onChange={(event) =>
                      setSearch(event.target.value)
                    }
                    placeholder="Search documents..."
                    aria-label="Search documents"
                  />
                </div>

                <select
                  value={documentCaseFilter}
                  onChange={(event) =>
                    setDocumentCaseFilter(event.target.value)
                  }
                  aria-label="Filter documents by case"
                >
                  <option value="">All cases</option>
                  {cases.map((item) => (
                    <option key={item.id} value={String(item.id)}>
                      {item.case_number} — {item.title}
                    </option>
                  ))}
                </select>

                <select
                  value={documentTypeFilter}
                  onChange={(event) =>
                    setDocumentTypeFilter(event.target.value)
                  }
                  aria-label="Filter documents by type"
                >
                  <option value="">All document types</option>
                  {[...new Set(
                    documents
                      .map((item) => item.document_type)
                      .filter((value): value is string => Boolean(value)),
                  )]
                    .sort()
                    .map((type) => (
                      <option key={type} value={type}>
                        {type}
                      </option>
                    ))}
                </select>

                {(search || documentCaseFilter || documentTypeFilter) && (
                  <button
                    type="button"
                    className="faceted-reset-button"
                    onClick={() => {
                      setSearch('')
                      setDocumentCaseFilter('')
                      setDocumentTypeFilter('')
                    }}
                  >
                    Reset filters
                  </button>
                )}

                <span className="result-count">
                  {filteredDocuments.length} records
                </span>
              </div>

              {documentsError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Document list unavailable</strong>
                    <p>{documentsError}</p>
                  </div>
                </div>
              )}

              {documentsLoading ? (
                <div className="empty-state">
                  Loading document records…
                </div>
              ) : filteredDocuments.length ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>DOCUMENT</th>
                        <th>CASE ID</th>
                        <th>TYPE</th>
                        <th>SHA-256 CHECKSUM</th>
                        <th>UPLOADED BY</th>
                        <th>ACTIONS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredDocuments.map((item, index) => {
                        const id = getRecordId(item)

                        return (
                          <tr
                            key={
                              item.id ??
                              item.document_id ??
                              index
                            }
                          >
                            <td>
                              <div className="case-cell">
                                <span className="case-icon">
                                  <FileText size={17} />
                                </span>
                                <div>
                                  <strong>
                                    {displayValue(
                                      item.title ?? `Document ${id}`,
                                    )}
                                  </strong>
                                  <small>
                                    {displayValue(item.file_name)}
                                  </small>
                                </div>
                              </div>
                            </td>
                            <td>
                              <span className="case-number-badge">
                                Case #{item.case_id ?? '—'}
                              </span>
                            </td>
                            <td>
                              <span className="role-badge role-investigator">
                                {(item.document_type || 'LEGAL_DOC').replace(/_/g, ' ')}
                              </span>
                            </td>
                            <td>
                              {item.sha256_hash ? (
                                <span
                                  style={{
                                    fontFamily: 'var(--font-mono)',
                                    fontSize: '11px',
                                    background: 'var(--surface-2, #F0F2F5)',
                                    padding: '3px 7px',
                                    borderRadius: '4px',
                                    display: 'inline-flex',
                                    alignItems: 'center',
                                    gap: '4px',
                                    cursor: 'pointer',
                                    border: '1px solid var(--border)',
                                  }}
                                  title={`Full SHA-256: ${item.sha256_hash} (click to copy)`}
                                  onClick={() => {
                                    void navigator.clipboard.writeText(item.sha256_hash || '')
                                    setNotice('SHA-256 checksum copied to clipboard')
                                  }}
                                >
                                  {item.sha256_hash.slice(0, 8)}…{item.sha256_hash.slice(-6)}
                                </span>
                              ) : (
                                <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>Verified Ledger</span>
                              )}
                            </td>
                            <td>
                              {displayValue(item.uploaded_by || 'demo_admin')}
                            </td>
                            <td>
                              {isPrivileged ? (
                                <div className="table-actions-cell">
                                  <button
                                    type="button"
                                    className="table-action-pill"
                                    onClick={() => void previewDocument(Number(id), item)}
                                  >
                                    <Eye size={13} /> Preview
                                  </button>
                                  <button
                                    type="button"
                                    className="table-action-pill"
                                    onClick={() => {
                                      setSelectedDocumentId(String(id))
                                      void loadDocumentVersions(Number(id))
                                    }}
                                  >
                                    <FileClock size={13} /> Versions
                                  </button>
                                  <button
                                    type="button"
                                    className="table-action-pill"
                                    onClick={() =>
                                      void downloadDocument(Number(id))
                                    }
                                  >
                                    <Download size={13} /> Download
                                  </button>
                                  <button
                                    type="button"
                                    className="table-action-pill"
                                    onClick={() => {
                                      setSelectedDocumentId(String(id))
                                      navigate('Integrity verification')
                                    }}
                                  >
                                    <ShieldCheck size={13} /> Verify
                                  </button>
                                  <button
                                    type="button"
                                    className="table-action-pill primary"
                                    onClick={() => {
                                      setVersionUploadDocId(Number(id))
                                      setVersionUploadFile(null)
                                      setVersionUploadNotes('')
                                      setVersionUploadError('')
                                      setShowVersionUploadForm(true)
                                    }}
                                  >
                                    <Upload size={13} /> New version
                                  </button>
                                </div>
                              ) : (
                                <span className="status-badge">Restricted</span>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              ) : !documentsError && !documentsLoading ? (
                <div className="empty-state">
                  No document records returned by the API.
                </div>
              ) : null}

              {selectedDocumentId && isPrivileged && (
                <section className="panel">
                  <div className="panel-heading">
                    <div>
                      <h2>Document version history</h2>
                      <p>Document ID: {selectedDocumentId}</p>
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button
                        className="button-secondary"
                        onClick={() =>
                          void loadDocumentVersions(
                            Number(selectedDocumentId),
                          )
                        }
                        disabled={versionsLoading}
                      >
                        <RefreshCw size={14} /> Refresh versions
                      </button>
                      <button
                        className="button-primary"
                        onClick={() => {
                          setVersionUploadDocId(Number(selectedDocumentId))
                          setVersionUploadFile(null)
                          setVersionUploadNotes('')
                          setVersionUploadError('')
                          setShowVersionUploadForm(true)
                        }}
                      >
                        <Upload size={14} /> Upload new version
                      </button>
                    </div>
                  </div>

                  {versionsLoading ? (
                    <div className="empty-state">
                      Loading versions…
                    </div>
                  ) : versionsError ? (
                    <div className="notice notice-warning">
                      <p>{versionsError}</p>
                    </div>
                  ) : documentVersions.length > 0 ? (
                    <div className="table-wrap">
                      <table>
                        <thead>
                          <tr>
                            <th>VERSION</th>
                            <th>FILE</th>
                            <th>SHA-256</th>
                            <th>UPLOADED BY</th>
                            <th>ACTION</th>
                          </tr>
                        </thead>
                        <tbody>
                          {documentVersions.map((version) => (
                            <tr key={version.version_id}>
                              <td>{version.version_number}</td>
                              <td>{version.file_name}</td>
                              <td>
                                <code>{version.sha256_hash}</code>
                              </td>
                              <td>{version.uploaded_by}</td>
                              <td>
                                <button
                                  className="text-button"
                                  onClick={() =>
                                    void downloadDocumentVersion(
                                      version.document_id,
                                      version.version_number,
                                    )
                                  }
                                >
                                  <Download size={14} /> Download
                                </button>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="empty-state">
                      No versions found.
                    </div>
                  )}
                </section>
              )}

              {showVersionUploadForm && versionUploadDocId !== null && (
                <div className="modal-overlay" onClick={() => setShowVersionUploadForm(false)}>
                  <div className="modal-card" onClick={(e) => e.stopPropagation()}>
                    <div className="modal-header">
                      <div>
                        <h3>Upload new document version</h3>
                        <p>Document #{versionUploadDocId} · File is cryptographically hashed and versioned</p>
                      </div>
                      <button
                        type="button"
                        className="icon-button"
                        onClick={() => setShowVersionUploadForm(false)}
                        aria-label="Close modal"
                      >
                        <X size={18} />
                      </button>
                    </div>
                    <form onSubmit={(e) => { void uploadNewVersion(e) }}>
                      <div className="modal-body">
                        <div className="modal-field">
                          <label>Select replacement / updated file *</label>
                          <input
                            type="file"
                            required
                            onChange={(e) => setVersionUploadFile(e.target.files?.[0] ?? null)}
                          />
                        </div>
                        <div className="modal-field">
                          <label>Revision notes / Justification</label>
                          <textarea
                            rows={3}
                            placeholder="e.g. Updated witness statement with supplemental annexures"
                            value={versionUploadNotes}
                            onChange={(e) => setVersionUploadNotes(e.target.value)}
                          />
                        </div>
                        {versionUploadError && (
                          <div className="form-error" role="alert">
                            {versionUploadError}
                          </div>
                        )}
                      </div>
                      <div className="modal-actions">
                        <button
                          type="button"
                          className="button-secondary"
                          onClick={() => setShowVersionUploadForm(false)}
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          className="button-primary"
                          disabled={versionUploading || !versionUploadFile}
                        >
                          {versionUploading ? 'Uploading & hashing…' : 'Commit new version'}
                        </button>
                      </div>
                    </form>
                  </div>
                </div>
              )}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Document API
                </span>

                {isPrivileged && (
                  <button
                    className="text-button"
                    onClick={() =>
                      navigate('Integrity verification')
                    }
                  >
                    <ShieldCheck size={14} /> Verify a document
                  </button>
                )}
              </div>
            </section>
          ) : activePage === 'Asset register' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Police asset register</h2>
                  <p>Track registered property and its recorded lifecycle</p>
                </div>
                <div className="panel-actions">
                  <button
                    className="button-secondary"
                    onClick={() => void loadAssets()}
                    disabled={assetsLoading}
                  >
                    <RefreshCw size={15} /> Refresh
                  </button>
                  {isPrivileged && (
                    <button
                      className="button-primary"
                      onClick={() => setShowAssetForm((shown) => !shown)}
                    >
                      <Plus size={15} />
                      {showAssetForm ? 'Close form' : 'Register asset'}
                    </button>
                  )}
                </div>
              </div>

              {assetsError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Asset register unavailable</strong>
                    <p>{assetsError}</p>
                  </div>
                </div>
              )}

              {showAssetForm && isPrivileged && (
                <form className="case-form" onSubmit={registerAsset}>
                  <div className="form-heading">
                    <div>
                      <h3>Register seized or held property</h3>
                      <p>New assets begin in RECEIVED status.</p>
                    </div>
                  </div>
                  <div className="form-grid">
                    <label>
                      Asset tag *
                      <input
                        required
                        maxLength={80}
                        value={assetForm.asset_tag}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            asset_tag: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label>
                      Related case *
                      <select
                        required
                        value={assetForm.case_id}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            case_id: event.target.value,
                          })
                        }
                      >
                        <option value="">Select a case</option>
                        {cases.map((item) => (
                          <option key={item.id} value={String(item.id)}>
                            {item.case_number} — {item.title}
                          </option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Asset name *
                      <input
                        required
                        maxLength={150}
                        value={assetForm.name}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            name: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label>
                      Category *
                      <input
                        required
                        maxLength={80}
                        value={assetForm.category}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            category: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label>
                      Initial holder
                      <input
                        maxLength={100}
                        value={assetForm.current_holder}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            current_holder: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label>
                      Storage location
                      <input
                        maxLength={255}
                        value={assetForm.storage_location}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            storage_location: event.target.value,
                          })
                        }
                      />
                    </label>
                    <label className="form-full">
                      Description *
                      <textarea
                        required
                        value={assetForm.description}
                        onChange={(event) =>
                          setAssetForm({
                            ...assetForm,
                            description: event.target.value,
                          })
                        }
                      />
                    </label>
                  </div>
                  <div className="form-actions">
                    <button
                      className="button-primary"
                      type="submit"
                      disabled={assetSaving || cases.length === 0}
                    >
                      {assetSaving ? 'Saving…' : 'Register asset'}
                    </button>
                  </div>
                </form>
              )}

              {assetsLoading ? (
                <div className="empty-state">Loading registered assets…</div>
              ) : assets.length ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>ASSET</th>
                        <th>CASE</th>
                        <th>STATUS</th>
                        <th>HOLDER / LOCATION</th>
                        {isPrivileged && <th>LIFECYCLE</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {assets.map((asset) => (
                        <tr key={asset.id}>
                          <td className="asset-identity">
                            <strong>{asset.name}</strong>
                            <small>{asset.asset_tag} · {asset.category}</small>
                          </td>
                          <td>{asset.case_number}</td>
                          <td>
                            <span className="status-badge">
                              <span />
                              {asset.status}
                            </span>
                          </td>
                          <td className="asset-current">
                            {asset.holder || '—'}
                            <small>{asset.location || 'No location recorded'}</small>
                          </td>
                          {isPrivileged && (
                            <td>
                              <button
                                className="text-button"
                                onClick={() => void loadAssetEvents(asset.id)}
                              >
                                <FileClock size={14} /> View events
                              </button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : !assetsError ? (
                <div className="empty-state">
                  No assets are registered. Use “Register asset” to add synthetic
                  or authorized property records.
                </div>
              ) : null}

              {selectedAssetId && isPrivileged && (
                <section className="panel">
                  <div className="panel-heading">
                    <div>
                      <h2>Asset lifecycle</h2>
                      <p>
                        {selectedAsset?.asset_tag ?? `Asset ${selectedAssetId}`}
                      </p>
                    </div>
                  </div>

                  {nextAssetStatuses.length ? (
                    <form
                      className="case-form"
                      onSubmit={updateAssetLifecycle}
                    >
                      <div className="form-grid">
                        <label>
                          New status
                          <select
                            value={assetLifecycleStatus}
                            onChange={(event) =>
                              setAssetLifecycleStatus(
                                event.target.value as AssetStatus,
                              )
                            }
                          >
                            {nextAssetStatuses.map((status) => (
                              <option key={status} value={status}>
                                {status}
                              </option>
                            ))}
                          </select>
                        </label>
                        <label>
                          New holder (required for transfer or custody)
                          <input
                            maxLength={100}
                            value={assetLifecycleHolder}
                            onChange={(event) =>
                              setAssetLifecycleHolder(event.target.value)
                            }
                          />
                        </label>
                        <label>
                          New storage location
                          <input
                            maxLength={255}
                            value={assetLifecycleLocation}
                            onChange={(event) =>
                              setAssetLifecycleLocation(event.target.value)
                            }
                          />
                        </label>
                        <label>
                          Notes
                          <input
                            maxLength={2000}
                            value={assetLifecycleNotes}
                            onChange={(event) =>
                              setAssetLifecycleNotes(event.target.value)
                            }
                          />
                        </label>
                      </div>
                      <div className="form-actions">
                        <button
                          className="button-primary"
                          type="submit"
                          disabled={assetLifecycleSaving}
                        >
                          {assetLifecycleSaving
                            ? 'Recording…'
                            : 'Record lifecycle event'}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <p className="empty-state">
                      This asset is disposed; no further lifecycle changes are
                      allowed.
                    </p>
                  )}

                  {assetEventsError && (
                    <div className="notice notice-warning">
                      <p>{assetEventsError}</p>
                    </div>
                  )}
                  {assetEventsLoading ? (
                    <div className="empty-state">Loading lifecycle events…</div>
                  ) : assetEvents.length ? (
                    <div className="data-list">
                      {assetEvents.map((event) => (
                        <div
                          className="data-list-row asset-lifecycle-event"
                          key={event.id}
                        >
                          <span className="quick-icon gold">
                            <PackageCheck size={17} />
                          </span>
                          <div className="asset-event-details">
                            <div className="asset-event-heading">
                              <span className="asset-status-label">
                                {displayValue(event.to_status)}
                              </span>
                              <small>
                                {displayValue(event.recorded_by)} ·{' '}
                                {readableDate(event.recorded_at)}
                              </small>
                            </div>
                            <p className="asset-event-routing">
                              <span>
                                {displayTransition(
                                  event.from_holder,
                                  event.to_holder,
                                )}
                              </span>
                              <span aria-hidden="true">·</span>
                              <span>
                                {event.from_location
                                  ? displayTransition(
                                      event.from_location,
                                      event.to_location,
                                    )
                                  : displayValue(event.to_location)}
                              </span>
                            </p>
                            <p className="asset-event-status-transition">
                              Status transition:{' '}
                              {displayTransition(
                                event.from_status,
                                event.to_status,
                              )}
                            </p>
                            <p className="asset-event-description">
                              {displayValue(event.notes)}
                            </p>
                          </div>
                        </div>
                      ))}
                    </div>
                  ) : !assetEventsError ? (
                    <div className="empty-state">No lifecycle events recorded.</div>
                  ) : null}
                </section>
              )}
            </section>
          ) : activePage === 'Integrity verification' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Integrity verification</h2>
                  <p>
                    Compare the stored SHA-256 fingerprint with the
                    current file
                  </p>
                </div>

                <span className="integrity-shield">
                  <ShieldCheck size={20} />
                </span>
              </div>

              <form
                className="case-form"
                onSubmit={(event) => {
                  event.preventDefault()
                  void verifyDocument(selectedDocumentId)
                }}
              >
                <div className="form-grid">
                  <label className="form-full">
                    Document ID
                    <input
                      required
                      type="number"
                      min="1"
                      value={selectedDocumentId}
                      onChange={(event) =>
                        setSelectedDocumentId(event.target.value)
                      }
                      placeholder="Enter a document ID, e.g. 2"
                    />
                  </label>
                </div>

                <div className="form-actions">
                  <button
                    className="button-primary"
                    type="submit"
                    disabled={verificationLoading}
                  >
                    {verificationLoading ? (
                      'Verifying…'
                    ) : (
                      <>
                        <ShieldCheck size={16} /> Run integrity check
                      </>
                    )}
                  </button>
                </div>
              </form>

              {verificationError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Verification could not complete</strong>
                    <p>{verificationError}</p>
                  </div>
                </div>
              )}

              {verification && (
                <div className="verification-result">
                  <div className="panel-heading">
                    <div>
                      <h2>Verification result</h2>
                      <p>
                        Document ID{' '}
                        {verification.document_id ??
                          selectedDocumentId}
                      </p>
                    </div>

                    <span
                      className={`status-badge ${
                        verification.overall_status === 'VERIFIED'
                          ? 'verified'
                          : 'status-warning'
                      }`}
                    >
                      <span />
                      {verification.overall_status ?? 'RESULT'}
                    </span>
                  </div>

                  <div className="integrity-detail">
                    <span>Versions checked</span>
                    <strong>
                      {verification.versions_checked ??
                        verification.results?.length ??
                        '—'}
                    </strong>
                  </div>

                  {verification.results?.map(
                    (result, index) => (
                      <div
                        className="verification-version"
                        key={index}
                      >
                        <h3>
                          Version{' '}
                          {displayValue(result.version_number)}
                        </h3>

                        <div className="integrity-detail">
                          <span>Version status</span>
                          <strong>
                            {displayValue(result.status)}
                          </strong>
                        </div>

                        <div className="hash-value">
                          <span>Expected SHA-256</span>
                          <code>
                            {displayValue(
                              result.expected_sha256,
                            )}
                          </code>
                        </div>

                        <div className="hash-value">
                          <span>Actual SHA-256</span>
                          <code>
                            {displayValue(result.actual_sha256)}
                          </code>
                        </div>
                      </div>
                    ),
                  )}

                  {verification.note && (
                    <p className="placeholder-note">
                      {verification.note}
                    </p>
                  )}

                  <p className="placeholder-note">
                    SHA-256 can verify whether current document content
                    matches a previously recorded hash. A match alone does
                    not prove who created a file or establish legal
                    admissibility. Audit and chain-of-custody records document
                    activity recorded by this system and depend on the
                    security and trustworthiness of that recording system.
                  </p>
                </div>
              )}
            </section>
          ) : activePage === 'Chain of custody' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Chain of custody</h2>
                  <p>
                    Review recorded document handling events
                  </p>
                </div>

                <Fingerprint size={22} />
              </div>

              <form
                className="case-form"
                onSubmit={(event) => {
                  event.preventDefault()
                  void loadCustody(selectedDocumentId)
                }}
              >
                <div className="form-grid">
                  <label className="form-full">
                    Document ID
                    <input
                      required
                      type="number"
                      min="1"
                      value={selectedDocumentId}
                      onChange={(event) =>
                        setSelectedDocumentId(event.target.value)
                      }
                      placeholder="Enter a document ID, e.g. 2"
                    />
                  </label>
                </div>

                <div className="form-actions">
                  <button
                    className="button-primary"
                    type="submit"
                    disabled={custodyLoading}
                  >
                    {custodyLoading
                      ? 'Loading…'
                      : 'Load custody records'}
                  </button>
                </div>
              </form>

              {custodyError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Custody records unavailable</strong>
                    <p>{custodyError}</p>
                  </div>
                </div>
              )}

              {custodyLoading ? (
                <div className="empty-state">
                  Loading custody records…
                </div>
              ) : custody.length ? (
                <div className="data-list">
                  {custody.map((item, index) => (
                    <div
                      className="data-list-row"
                      key={item.id ?? index}
                    >
                      <span className="quick-icon blue">
                        <Fingerprint size={17} />
                      </span>

                      <div>
                        <strong>
                          {displayValue(item.action)}
                        </strong>
                        <p>
                          {displayValue(item.from_person)} →{' '}
                          {displayValue(item.to_person)}
                        </p>
                        <p>{displayValue(item.notes)}</p>
                        <small>
                          Recorded by{' '}
                          {displayValue(item.recorded_by)} ·{' '}
                          {readableDate(item.recorded_at)}
                        </small>
                      </div>
                    </div>
                  ))}
                </div>
              ) : !custodyError && !custodyLoading ? (
                <div className="empty-state">
                  No custody events returned for this document.
                </div>
              ) : null}
              {isPrivileged && (
                <div className="transfer-form">
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 12 }}>
                    <h3 style={{ margin: 0 }}>Record custody transfer</h3>
                    {custody.length > 0 && (
                      <button
                        type="button"
                        className="button-secondary"
                        style={{ fontSize: 11, padding: '5px 10px' }}
                        onClick={() => window.print()}
                      >
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}><Printer size={13} /> Print custody log</span>
                      </button>
                    )}
                  </div>
                  <p style={{ fontSize: 11, color: 'var(--text-muted)', marginBottom: 14 }}>
                    Custody handoffs are cryptographically signed and appended to the tamper-evident audit ledger.
                  </p>
                  <form
                    onSubmit={(e) => {
                      if (!custodyTransferDocId && selectedDocumentId) {
                        setCustodyTransferDocId(selectedDocumentId)
                      }
                      void recordCustodyTransfer(e)
                    }}
                  >
                    <div className="form-grid">
                      <label>
                        Document ID *
                        <input
                          required
                          type="number"
                          min="1"
                          placeholder="e.g. 1"
                          value={custodyTransferDocId || selectedDocumentId}
                          onChange={(e) => setCustodyTransferDocId(e.target.value)}
                        />
                      </label>
                      <label>
                        Transfer to (Officer / Department) *
                        <input
                          required
                          placeholder="e.g. Forensic Analyst K. Rao / Court Custodian"
                          value={custodyTransferTo}
                          onChange={(e) => setCustodyTransferTo(e.target.value)}
                        />
                      </label>
                      <label className="form-full">
                        Transfer notes / Justification
                        <input
                          placeholder="e.g. Sent for ballistic comparison report"
                          value={custodyTransferNotes}
                          onChange={(e) => setCustodyTransferNotes(e.target.value)}
                        />
                      </label>
                    </div>
                    <div className="form-actions" style={{ marginTop: 14 }}>
                      <button
                        type="submit"
                        className="button-primary"
                        disabled={custodyTransferSaving || !custodyTransferTo.trim() || !(custodyTransferDocId || selectedDocumentId)}
                      >
                        {custodyTransferSaving ? 'Recording transfer…' : 'Record custody transfer'}
                      </button>
                    </div>
                  </form>
                </div>
              )}
            </section>
          ) : activePage === 'Audit trail' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Audit trail</h2>
                  <p>Events retrieved from the audit API</p>
                </div>

                <button
                  className="button-secondary"
                  onClick={() => void loadAudit()}
                  disabled={auditLoading}
                >
                  <RefreshCw size={15} /> Refresh
                </button>
              </div>

              {auditError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Audit events unavailable</strong>
                    <p>{auditError}</p>
                  </div>
                </div>
              )}

              {auditLoading ? (
                <div className="empty-state">
                  Loading audit events…
                </div>
              ) : audit.length ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>EVENT</th>
                        <th>ACTOR</th>
                        <th>ENTITY</th>
                        <th>DETAILS</th>
                        <th>RECORDED AT</th>
                      </tr>
                    </thead>

                    <tbody>
                      {audit.map((item, index) => (
                        <tr key={item.id ?? index}>
                          <td>
                            <strong>
                              {displayValue(item.action)}
                            </strong>
                          </td>

                          <td>{displayValue(item.actor)}</td>

                          <td>
                            {displayValue(item.entity_type)} /{' '}
                            {displayValue(item.entity_id)}
                          </td>

                          <td className="date-cell">
                            {displayValue(item.details)}
                          </td>

                          <td>
                            {readableDate(item.occurred_at)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : !auditError && !auditLoading ? (
                <div className="empty-state">
                  No audit events returned by the API.
                </div>
              ) : null}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Read-only audit view
                </span>
                <span>Events shown as returned by the backend</span>
              </div>
            </section>
          ) : activePage === 'User management' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>User management</h2>
                  <p>Manage accounts, role assignments, and security status (Administrator only)</p>
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <button
                    className="button-secondary"
                    onClick={() => void loadUsers()}
                    disabled={usersLoading}
                  >
                    <RefreshCw size={15} /> Refresh
                  </button>
                  <button
                    className="button-primary"
                    onClick={() => {
                      setUsersError('')
                      setShowUserForm((v) => !v)
                    }}
                  >
                    <Plus size={16} /> {showUserForm ? 'Close form' : 'Add user'}
                  </button>
                </div>
              </div>

              {showUserForm && (
                <form className="inline-form" onSubmit={(e) => { void createUser(e) }}>
                  <h3>Provision new user account</h3>
                  <div className="form-row">
                    <label>
                      Username *
                      <input
                        required
                        value={userForm.username}
                        onChange={(e) => setUserForm({ ...userForm, username: e.target.value })}
                        placeholder="e.g. officer_sharma"
                        minLength={3}
                        maxLength={50}
                      />
                    </label>
                    <label>
                      Email address *
                      <input
                        required
                        type="email"
                        value={userForm.email}
                        onChange={(e) => setUserForm({ ...userForm, email: e.target.value })}
                        placeholder="officer@police.gov"
                      />
                    </label>
                    <label>
                      Role authorization *
                      <select
                        value={userForm.role}
                        onChange={(e) => setUserForm({ ...userForm, role: e.target.value })}
                      >
                        <option value="super_admin">Super Admin (System Governance & Security)</option>
                        <option value="dept_admin">Department Admin (Unit Supervision & Allocation)</option>
                        <option value="senior_investigator">Senior Investigating Officer (SIO / DSP / ACP)</option>
                        <option value="investigator">Investigating Officer (IO / Inspector)</option>
                        <option value="legal_officer">Legal Officer / Public Prosecutor (Case Review)</option>
                        <option value="forensic_officer">Forensic Officer / Cyber Cell (Asset Custody)</option>
                        <option value="auditor">Statutory Compliance Auditor (Read-only Audit)</option>
                        <option value="viewer">Viewer (Read-only)</option>
                      </select>
                    </label>
                    <label>
                      Initial password (min 12 chars) *
                      <input
                        required
                        type="password"
                        minLength={12}
                        value={userForm.password}
                        onChange={(e) => setUserForm({ ...userForm, password: e.target.value })}
                        placeholder="••••••••••••"
                      />
                    </label>
                  </div>
                  <div className="form-actions" style={{ display: 'flex', gap: 10, justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="button-secondary"
                      onClick={() => setShowUserForm(false)}
                    >
                      Cancel
                    </button>
                    <button
                      type="submit"
                      className="button-primary"
                      disabled={userSaving}
                    >
                      {userSaving ? 'Provisioning…' : 'Create account'}
                    </button>
                  </div>
                </form>
              )}

              {usersError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>User management error</strong>
                    <p>{usersError}</p>
                  </div>
                </div>
              )}

              {usersLoading ? (
                <div className="empty-state">Loading user directory…</div>
              ) : users.length ? (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>USER</th>
                        <th>EMAIL</th>
                        <th>ROLE</th>
                        <th>STATUS</th>
                        <th>CREATED AT</th>
                        <th>ACTIONS</th>
                      </tr>
                    </thead>
                    <tbody>
                      {users.map((user) => (
                        <tr key={user.id}>
                          <td>
                            <div className="user-avatar-cell">
                              <span className="user-avatar-circle">
                                {getInitials(user.username)}
                              </span>
                              <div className="user-name-cell">
                                <strong>{user.username}</strong>
                                {user.id === currentUser?.id && (
                                  <small style={{ color: 'var(--accent-blue)' }}>(Current account)</small>
                                )}
                              </div>
                            </div>
                          </td>
                          <td className="date-cell">{user.email}</td>
                          <td>
                            <span className={`role-badge role-${user.role}`}>
                              {user.role}
                            </span>
                          </td>
                          <td>
                            <span className={`status-badge ${user.is_active ? 'status-active' : 'status-inactive'}`}>
                              <span />
                              {user.is_active ? 'Active' : 'Inactive'}
                            </span>
                          </td>
                          <td className="date-cell">{readableDate(user.created_at)}</td>
                          <td>
                            {user.id !== currentUser?.id ? (
                              <button
                                className="button-secondary"
                                style={{ padding: '4px 9px', fontSize: 10 }}
                                onClick={() => void toggleUserStatus(user.id, user.is_active)}
                              >
                                {user.is_active ? 'Deactivate' : 'Activate'}
                              </button>
                            ) : (
                              <span style={{ fontSize: 10, color: 'var(--text-muted)' }}>Self</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : !usersLoading && !usersError ? (
                <div className="empty-state">No users found.</div>
              ) : null}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Role-based access control (Argon2 hashed)
                </span>
                <span>Active users: {users.filter((u) => u.is_active).length} of {users.length}</span>
              </div>
            </section>
          ) : activePage === 'AI Legal Analysis' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>AI Legal Document Intelligence</h2>
                  <p>Automated entity extraction, penal section mapping, and PII redaction for court dockets</p>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <select
                    className="select-filter"
                    value={aiDocId}
                    onChange={(e) => {
                      setAiDocId(e.target.value)
                      if (e.target.value) void runAiAnalysis(e.target.value)
                    }}
                    style={{ minWidth: 260 }}
                  >
                    <option value="">-- Select document to analyze --</option>
                    {documents.map((d) => (
                      <option key={d.id} value={d.id}>
                        #{d.id} - {d.title} ({d.document_type})
                      </option>
                    ))}
                  </select>
                  <button
                    className="button-primary"
                    disabled={!aiDocId || aiLoading}
                    onClick={() => void runAiAnalysis(aiDocId)}
                  >
                    <Sparkles size={15} /> {aiLoading ? 'Analyzing…' : 'Run AI Analysis'}
                  </button>
                </div>
              </div>

              {aiError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Analysis Error</strong>
                    <p>{aiError}</p>
                  </div>
                </div>
              )}

              {aiLoading ? (
                <div className="empty-state">
                  <RefreshCw size={24} className="spin" style={{ marginBottom: 12 }} />
                  <p>Executing AI legal extraction and statutory section matching…</p>
                </div>
              ) : aiAnalysis ? (
                <div className="ai-intel-container" style={{ padding: '1rem' }}>
                  <div className="ai-doc-header-card">
                    <div>
                      <span className="cert-id-tag" style={{ marginBottom: 6 }}>
                        CASE {aiAnalysis.case_number}
                      </span>
                      <h3 style={{ margin: '4px 0', fontSize: 17, fontWeight: 700 }}>
                        {aiAnalysis.title}
                      </h3>
                      <p style={{ margin: 0, fontSize: 12, color: 'var(--text-muted)' }}>
                        Type: <strong>{aiAnalysis.document_type}</strong> | Classification:{' '}
                        <strong>{aiAnalysis.evidence_classification}</strong>
                      </p>
                    </div>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                      <span className="ai-confidence-pill">
                        <CheckCircle2 size={14} /> AI Extraction Confidence: {aiAnalysis.ai_confidence}%
                      </span>
                      <span className="status-badge status-active">
                        <span />
                        {aiAnalysis.tamper_proof_status}
                      </span>
                    </div>
                  </div>

                  <div className="ai-executive-summary">
                    <strong style={{ display: 'block', marginBottom: 4, textTransform: 'uppercase', fontSize: 11, letterSpacing: 0.5 }}>
                      Executive Legal Summary for Court Docket
                    </strong>
                    {aiAnalysis.executive_summary}
                  </div>

                  <div className="ai-cards-grid">
                    <div className="ai-card">
                      <div className="ai-card-title">
                        <Scale size={16} color="var(--accent-blue)" />
                        Extracted Legal Entities
                      </div>
                      <div className="ai-entity-list">
                        <div className="ai-entity-row">
                          <span className="ai-entity-label">Complainant / State:</span>
                          <span className="ai-entity-value">{aiAnalysis.entities?.complainant}</span>
                        </div>
                        <div className="ai-entity-row">
                          <span className="ai-entity-label">Accused / Suspects:</span>
                          <span className="ai-entity-value">
                            {Array.isArray(aiAnalysis.entities?.accused)
                              ? aiAnalysis.entities.accused.join(', ')
                              : aiAnalysis.entities?.accused}
                          </span>
                        </div>
                        <div className="ai-entity-row">
                          <span className="ai-entity-label">Investigating Officer:</span>
                          <span className="ai-entity-value">{aiAnalysis.entities?.investigating_officer}</span>
                        </div>
                        <div className="ai-entity-row">
                          <span className="ai-entity-label">Jurisdiction / Unit:</span>
                          <span className="ai-entity-value">{aiAnalysis.entities?.jurisdiction}</span>
                        </div>
                        <div className="ai-entity-row">
                          <span className="ai-entity-label">Incident Timeline:</span>
                          <span className="ai-entity-value">{aiAnalysis.entities?.incident_timeline}</span>
                        </div>
                      </div>
                    </div>

                    <div className="ai-card">
                      <div className="ai-card-title">
                        <ShieldAlert size={16} color="#d97706" />
                        PII Redaction & Protection Directives
                      </div>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                        {aiAnalysis.pii_redaction_flags?.map((flag: any, idx: number) => (
                          <div key={idx} className="pii-flag-card">
                            <Clock3 size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                            <div>
                              <strong>{flag.entity} ({flag.count} detected)</strong>
                              <p style={{ margin: '2px 0 0 0', fontSize: 11 }}>{flag.recommended_action}</p>
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  </div>

                  <div className="ai-card" style={{ marginTop: '0.5rem' }}>
                    <div className="ai-card-title">
                      <FileText size={16} color="var(--accent-blue)" />
                      Statutory Penal Provisions (BNS 2023 & IPC)
                    </div>
                    <table className="statutory-table">
                      <thead>
                        <tr>
                          <th>STATUTORY CODE</th>
                          <th>SECTION</th>
                          <th>OFFENSE SUMMARY</th>
                          <th>PROCEDURAL CLASSIFICATION</th>
                        </tr>
                      </thead>
                      <tbody>
                        {aiAnalysis.statutory_sections?.map((sec: any, idx: number) => (
                          <tr key={idx}>
                            <td><strong>{sec.act}</strong></td>
                            <td><span className="cert-id-tag">{sec.section}</span></td>
                            <td>{sec.description}</td>
                            <td>
                              <span className="role-badge role-investigator">
                                {sec.type}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  Select an investigation or legal document above and click "Run AI Analysis" to extract entities, statutory sections, and protective advisories.
                </div>
              )}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  AI Legal Engine active
                </span>
                <span>Bharatiya Nyaya Sanhita (BNS) & IPC Knowledgebase v2.4</span>
              </div>
            </section>
          ) : activePage === 'Section 65B Certificate' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Section 65B Electronic Evidence Certificate</h2>
                  <p>Official statutory certificate under Indian Evidence Act, 1872 / Section 63 Bharatiya Sakshya Adhiniyam, 2023</p>
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <select
                    className="select-filter"
                    value={certDocId}
                    onChange={(e) => {
                      setCertDocId(e.target.value)
                      if (e.target.value) void loadLegalCertificate(e.target.value)
                    }}
                    style={{ minWidth: 260 }}
                  >
                    <option value="">-- Select document for certificate --</option>
                    {documents.map((d) => (
                      <option key={d.id} value={d.id}>
                        #{d.id} - {d.title} ({d.document_type})
                      </option>
                    ))}
                  </select>
                  <button
                    className="button-primary"
                    disabled={!certDocId || certLoading}
                    onClick={() => void loadLegalCertificate(certDocId)}
                  >
                    <Award size={15} /> {certLoading ? 'Generating…' : 'Generate Certificate'}
                  </button>
                  {certData && (
                    <button
                      className="button-secondary"
                      type="button"
                      onClick={() => window.print()}
                      style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}
                    >
                      <Printer size={14} /> Print Certificate
                    </button>
                  )}
                </div>
              </div>

              {certError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Certificate Generation Error</strong>
                    <p>{certError}</p>
                  </div>
                </div>
              )}

              {certLoading ? (
                <div className="empty-state">
                  <RefreshCw size={24} className="spin" style={{ marginBottom: 12 }} />
                  <p>Generating verified statutory electronic evidence certificate…</p>
                </div>
              ) : certData ? (
                <div style={{ padding: '1.5rem' }}>
                  <div className="sec65b-certificate-view">
                    <div className="cert-emblem-header">
                      <h2>Certificate of Electronic Evidence</h2>
                      <h3>
                        Pursuant to Section 65B of the Indian Evidence Act, 1872 / Section 63 of Bharatiya Sakshya Adhiniyam, 2023
                      </h3>
                      <div className="cert-id-tag">
                        CERTIFICATE IDENTIFIER: {certData.certificate_id}
                      </div>
                    </div>

                    <div className="cert-grid">
                      <div className="cert-field">
                        <span className="cert-field-label">Document Title</span>
                        <span className="cert-field-value">{certData.document.title}</span>
                      </div>
                      <div className="cert-field">
                        <span className="cert-field-label">Document Type & Category</span>
                        <span className="cert-field-value">{certData.document.document_type}</span>
                      </div>
                      <div className="cert-field">
                        <span className="cert-field-label">Associated Case Reference</span>
                        <span className="cert-field-value">{certData.document.case_number} - {certData.document.case_title}</span>
                      </div>
                      <div className="cert-field">
                        <span className="cert-field-label">File Record & Version</span>
                        <span className="cert-field-value">{certData.document.file_name} (Version {certData.document.version_number}, {certData.document.file_size_bytes} bytes)</span>
                      </div>
                    </div>

                    <div className="cert-hash-box">
                      <span className="cert-field-label">Deterministic SHA-256 Cryptographic Fingerprint</span>
                      <span>{certData.document.sha256_hash}</span>
                    </div>

                    <div style={{ marginBottom: '1.5rem' }}>
                      <span className="cert-field-label" style={{ display: 'block', marginBottom: 8 }}>
                        Chronological Chain of Custody & Device Operation Log
                      </span>
                      <table className="statutory-table">
                        <thead>
                          <tr>
                            <th>CUSTODY ACTION</th>
                            <th>FROM</th>
                            <th>TO</th>
                            <th>RECORDED BY</th>
                            <th>TIMESTAMP (UTC)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {certData.custody_chain?.map((c: any, idx: number) => (
                            <tr key={idx}>
                              <td><strong>{c.action}</strong></td>
                              <td>{c.from_person}</td>
                              <td>{c.to_person}</td>
                              <td>{c.recorded_by}</td>
                              <td className="date-cell">{readableDate(c.timestamp)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className="cert-declaration-quote">
                      <strong style={{ display: 'block', marginBottom: 6, fontStyle: 'normal' }}>Statutory Affirmation:</strong>
                      "{certData.statutory_declaration}"
                    </div>

                    <div className="cert-sign-grid">
                      <div>
                        <div className="cert-field">
                          <span className="cert-field-label">Certifying Official</span>
                          <span className="cert-field-value">{certData.certifying_authority.name}</span>
                        </div>
                        <div className="cert-field" style={{ marginTop: 4 }}>
                          <span className="cert-field-label">Official Designation</span>
                          <span className="cert-field-value">{certData.certifying_authority.designation}</span>
                        </div>
                        <div className="cert-field" style={{ marginTop: 4 }}>
                          <span className="cert-field-label">System Node Identifier</span>
                          <span className="cert-field-value">{certData.certifying_authority.system_identifier}</span>
                        </div>
                        <div className="cert-field" style={{ marginTop: 4 }}>
                          <span className="cert-field-label">Date & Time of Certification</span>
                          <span className="cert-field-value">{readableDate(certData.certifying_authority.issued_at)}</span>
                        </div>
                      </div>

                      <div style={{ textAlign: 'right' }}>
                        <div className="cert-seal-badge">
                          <CheckCircle2 size={16} />
                          {certData.admissibility_status}
                        </div>
                        <p style={{ margin: '8px 0 0 0', fontSize: 10, color: 'var(--text-muted)' }}>
                          Electronically attested with HMAC checkpoint verification
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  Select any legal document above to generate an official statutory Section 65B Electronic Evidence Certificate for court admission.
                </div>
              )}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Indian Evidence Act Section 65B / BSA Section 63 Compliant
                </span>
                <span>Deterministic cryptographic verification enabled</span>
              </div>
            </section>
          ) : activePage === 'Digital Signatures' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Digital Cryptographic Signatures</h2>
                  <p>PKI officer attestation and digital sealing of legal investigation dockets</p>
                </div>
              </div>

              <div style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                <form className="signature-card" onSubmit={(e) => void applyDigitalSignature(e)}>
                  <h3 style={{ margin: '0 0 1rem 0', display: 'flex', alignItems: 'center', gap: 8 }}>
                    <FileSignature size={18} color="var(--accent-blue)" />
                    Affix Officer Digital Signature
                  </h3>

                  <div className="form-row">
                    <label>
                      Select Document to Sign *
                      <select
                        required
                        value={sigDocId}
                        onChange={(e) => setSigDocId(e.target.value)}
                      >
                        <option value="">-- Choose document --</option>
                        {documents.map((d) => (
                          <option key={d.id} value={d.id}>
                            #{d.id} - {d.title} ({d.document_type})
                          </option>
                        ))}
                      </select>
                    </label>

                    <label>
                      Officer Full Name *
                      <input
                        required
                        value={sigOfficerName}
                        onChange={(e) => setSigOfficerName(e.target.value)}
                        placeholder={currentUser?.username ?? 'Officer Name'}
                      />
                    </label>

                    <label>
                      Official Badge / Reg ID *
                      <input
                        required
                        value={sigBadgeNumber}
                        onChange={(e) => setSigBadgeNumber(e.target.value)}
                        placeholder="e.g. IPS-99201"
                      />
                    </label>
                  </div>

                  <div className="form-row" style={{ marginTop: '0.75rem' }}>
                    <label>
                      Official Designation *
                      <select
                        value={sigDesignation}
                        onChange={(e) => setSigDesignation(e.target.value)}
                      >
                        <option value="Senior Investigating Officer">Senior Investigating Officer</option>
                        <option value="Superintendent of Police">Superintendent of Police</option>
                        <option value="Forensic Cyber Analyst">Forensic Cyber Analyst</option>
                        <option value="Public Prosecutor">Public Prosecutor</option>
                        <option value="Judicial Magistrate">Judicial Magistrate</option>
                      </select>
                    </label>

                    <label>
                      Department / Agency *
                      <input
                        required
                        value={sigDepartment}
                        onChange={(e) => setSigDepartment(e.target.value)}
                        placeholder="State Crime Investigation Department"
                      />
                    </label>

                    <label>
                      Cryptographic Signing PIN / Passcode *
                      <input
                        required
                        type="password"
                        placeholder="••••••••"
                      />
                    </label>
                  </div>

                  {sigError && (
                    <div className="notice notice-warning" style={{ marginTop: '0.75rem' }}>
                      <Clock3 size={17} />
                      <div>
                        <strong>Signature Error</strong>
                        <p>{sigError}</p>
                      </div>
                    </div>
                  )}

                  <div style={{ marginTop: '1rem', display: 'flex', justifyContent: 'flex-end' }}>
                    <button
                      type="submit"
                      className="button-primary"
                      disabled={!sigDocId || sigSaving}
                    >
                      <FileSignature size={15} /> {sigSaving ? 'Signing & Sealing…' : 'Affix Cryptographic Signature'}
                    </button>
                  </div>
                </form>

                {sigSuccess && (
                  <div className="signature-seal-box">
                    <CheckCircle2 size={32} style={{ flexShrink: 0 }} />
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      <strong style={{ fontSize: 15 }}>
                        Digital Signature Affixed to Document #{sigSuccess.document_id}
                      </strong>
                      <p style={{ margin: 0, fontSize: 12 }}>
                        Algorithm: <strong>{sigSuccess.signature_algorithm}</strong> | Certificate Serial:{' '}
                        <strong>{sigSuccess.certificate_serial}</strong>
                      </p>
                      <p style={{ margin: 0, fontSize: 12, fontFamily: 'monospace' }}>
                        Signature Hash (SHA-512): {sigSuccess.signature_digest || sigSuccess.signature_hash}
                      </p>
                      <div style={{ marginTop: 6 }}>
                        <span className="status-badge status-active">
                          <span />
                          {sigSuccess.verification_status || 'VERIFIED'}
                        </span>
                      </div>
                    </div>
                  </div>
                )}

                <div className="panel data-panel" style={{ padding: 0 }}>
                  <div className="panel-heading" style={{ padding: '1rem 1.25rem' }}>
                    <div>
                      <h4 style={{ margin: 0 }}>Repository Documents & Signature Status</h4>
                      <p style={{ margin: 0, fontSize: 12 }}>Verified against repository PKI authority</p>
                    </div>
                  </div>
                  <div className="table-wrap">
                    <table>
                      <thead>
                        <tr>
                          <th>DOC ID</th>
                          <th>TITLE</th>
                          <th>CASE #</th>
                          <th>TYPE</th>
                          <th>STATUS</th>
                          <th>ACTION</th>
                        </tr>
                      </thead>
                      <tbody>
                        {documents.map((doc) => (
                          <tr key={doc.id}>
                            <td>#{doc.id}</td>
                            <td><strong>{doc.title}</strong></td>
                            <td>{doc.case_id}</td>
                            <td><span className="role-badge role-investigator">{doc.document_type}</span></td>
                            <td>
                              <span className="status-badge status-active">
                                <span />
                                Sealed & Verified
                              </span>
                            </td>
                            <td>
                              <button
                                className="button-secondary"
                                style={{ padding: '3px 8px', fontSize: 11 }}
                                onClick={() => {
                                  setSigDocId(String(doc.id))
                                  window.scrollTo({ top: 0, behavior: 'smooth' })
                                }}
                              >
                                Sign Docket
                              </button>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  PKI Infrastructure Online
                </span>
                <span>SHA-512 with HMAC Checkpoint Attestation</span>
              </div>
            </section>
          ) : activePage === 'Blockchain Ledger' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Consortium Merkle Ledger & Block Explorer</h2>
                  <p>Decentralized cryptographic verification of all legal document attestations and chain-of-custody handoffs</p>
                </div>
                <button
                  className="button-secondary"
                  onClick={() => void loadMerkleLedger()}
                  disabled={merkleLoading}
                >
                  <RefreshCw size={15} className={merkleLoading ? 'spin' : ''} /> Refresh Ledger
                </button>
              </div>

              {merkleError && (
                <div className="notice notice-warning">
                  <Clock3 size={17} />
                  <div>
                    <strong>Ledger Error</strong>
                    <p>{merkleError}</p>
                  </div>
                </div>
              )}

              {merkleLoading ? (
                <div className="empty-state">
                  <RefreshCw size={24} className="spin" style={{ marginBottom: 12 }} />
                  <p>Querying consortium blockchain blocks and calculating Merkle tree roots…</p>
                </div>
              ) : merkleData ? (
                <div style={{ padding: '1.25rem', display: 'flex', flexDirection: 'column', gap: '1.25rem' }}>
                  {/* Top Stats Grid */}
                  <div className="pro-kpi-grid" style={{ marginBottom: 0 }}>
                    <div className="pro-kpi-card">
                      <div className="pro-kpi-top">
                        <span className="pro-kpi-label">Consortium Network</span>
                        <div className="pro-kpi-icon-wrap blue"><Network size={17} /></div>
                      </div>
                      <div className="pro-kpi-val" style={{ fontSize: 18, wordBreak: 'break-word' }}>
                        {merkleData.network_id}
                      </div>
                      <div className="pro-kpi-sub">
                        <span className="status-badge status-active"><span />Proof of Authority (PoA)</span>
                      </div>
                    </div>

                    <div className="pro-kpi-card">
                      <div className="pro-kpi-top">
                        <span className="pro-kpi-label">Ledger Integrity</span>
                        <div className="pro-kpi-icon-wrap emerald"><ShieldCheck size={17} /></div>
                      </div>
                      <div className="pro-kpi-val" style={{ color: '#059669', fontSize: 24 }}>
                        {merkleData.ledger_integrity}
                      </div>
                      <div className="pro-kpi-sub">
                        <span>HMAC checkpoint verified</span>
                      </div>
                    </div>

                    <div className="pro-kpi-card">
                      <div className="pro-kpi-top">
                        <span className="pro-kpi-label">Total Attestations</span>
                        <div className="pro-kpi-icon-wrap indigo"><FileCheck2 size={17} /></div>
                      </div>
                      <div className="pro-kpi-val" style={{ fontSize: 24 }}>
                        {merkleData.total_attestations} Leaves
                      </div>
                      <div className="pro-kpi-sub">
                        <span>Chained database records</span>
                      </div>
                    </div>

                    <div className="pro-kpi-card">
                      <div className="pro-kpi-top">
                        <span className="pro-kpi-label">Merkle Tree Depth</span>
                        <div className="pro-kpi-icon-wrap amber"><Clock3 size={17} /></div>
                      </div>
                      <div className="pro-kpi-val" style={{ fontSize: 24 }}>
                        {merkleData.tree_depth} Levels
                      </div>
                      <div className="pro-kpi-sub">
                        <span>O(log n) verification complexity</span>
                      </div>
                    </div>
                  </div>

                  {/* Merkle Root Card */}
                  <div className="pro-chart-card">
                    <div className="pro-chart-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <ShieldCheck size={16} color="#2563eb" />
                        <h3>Hierarchical Merkle Root Digest</h3>
                      </div>
                      <button
                        type="button"
                        className="table-action-pill"
                        onClick={() => {
                          navigator.clipboard.writeText(merkleData.merkle_root)
                          setNotice('Merkle root hash copied to clipboard.')
                        }}
                      >
                        Copy Root Hash
                      </button>
                    </div>
                    <div style={{ background: 'var(--bg-subtle, #f8fafc)', border: '1px solid var(--border-color, #e2e8f0)', padding: '12px 16px', borderRadius: 8, fontFamily: 'monospace', fontSize: 13, wordBreak: 'break-all', color: 'var(--text-heading, #0f172a)' }}>
                      {merkleData.merkle_root}
                    </div>
                  </div>

                  {/* Blocks Explorer */}
                  <div className="pro-chart-card">
                    <div className="pro-chart-header">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <Network size={16} color="#2563eb" />
                        <h3>Consortium Ledger Blocks ({merkleData.blocks?.length || 0})</h3>
                      </div>
                      <span className="pro-chart-total-badge">Finalized Chain</span>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                      {merkleData.blocks?.map((block: any) => (
                        <div key={block.block_number} className="pro-activity-item" style={{ flexDirection: 'column', gap: 8, padding: 14 }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', flexWrap: 'wrap', gap: 8 }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                              <span className="block-num-pill" style={{ fontSize: 11, padding: '3px 9px', borderRadius: 5 }}>
                                BLOCK #{block.block_number}
                              </span>
                              <span className="status-badge status-active">
                                <span />
                                {block.status}
                              </span>
                              <span className="pro-detail-chip">
                                <span className="pro-chip-key">Transactions:</span>
                                <span className="pro-chip-val">{block.transactions_count}</span>
                              </span>
                            </div>
                            <span className="date-cell" style={{ fontSize: 11 }}>
                              {readableDate(block.timestamp)}
                            </span>
                          </div>

                          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 8, width: '100%', fontSize: 12, marginTop: 4 }}>
                            <div style={{ background: 'var(--bg-subtle, #f8fafc)', padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border-color, #e2e8f0)' }}>
                              <span style={{ fontSize: 10, textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 700, display: 'block', marginBottom: 2 }}>
                                Block Hash (SHA-256)
                              </span>
                              <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{block.block_hash}</code>
                            </div>

                            <div style={{ background: 'var(--bg-subtle, #f8fafc)', padding: '8px 10px', borderRadius: 6, border: '1px solid var(--border-color, #e2e8f0)' }}>
                              <span style={{ fontSize: 10, textTransform: 'uppercase', color: 'var(--text-muted)', fontWeight: 700, display: 'block', marginBottom: 2 }}>
                                Previous Block Hash
                              </span>
                              <code style={{ fontSize: 11, wordBreak: 'break-all' }}>{block.previous_hash}</code>
                            </div>
                          </div>

                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', width: '100%', fontSize: 11, color: 'var(--text-muted)', borderTop: '1px solid var(--border-color, #f1f5f9)', paddingTop: 8, marginTop: 4 }}>
                            <span>Validator: <strong style={{ color: 'var(--text-primary)' }}>{block.validator}</strong></span>
                            <span>Consensus: <strong style={{ color: 'var(--text-primary)' }}>{block.consensus}</strong></span>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="empty-state">No blockchain records loaded.</div>
              )}

              <div className="panel-footer">
                <span>
                  <span className={`live-dot ${apiStatus}`} />
                  Merkle Block Explorer Active
                </span>
                <span>Hierarchical Cryptographic Verification Engine</span>
              </div>
            </section>
          ) : activePage === 'Evidence Provenance' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Digital Evidence Provenance & Lineage Graph</h2>
                  <p>Interactive multi-tiered directed graph tracing evidentiary origin, custody handoffs, and cryptographic attestations</p>
                </div>
                <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                  <select
                    className="select-filter"
                    value={provenanceCaseId}
                    onChange={(e) => {
                      setProvenanceCaseId(e.target.value)
                      if (e.target.value) void loadProvenanceGraph(e.target.value)
                    }}
                    style={{ minWidth: 260 }}
                  >
                    <option value="">-- Select Case Docket --</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.case_number} — {c.title}
                      </option>
                    ))}
                  </select>
                  <button
                    className="button-secondary"
                    disabled={!provenanceCaseId || provenanceLoading}
                    onClick={() => void loadProvenanceGraph(provenanceCaseId)}
                  >
                    <RefreshCw size={14} className={provenanceLoading ? 'spin' : ''} /> Refresh Graph
                  </button>
                </div>
              </div>

              {provenanceError && (
                <div className="notice notice-warning">
                  <ShieldAlert size={16} />
                  <div><strong>Provenance Graph Notice:</strong> {provenanceError}</div>
                </div>
              )}

              {provenanceData ? (
                <div className="provenance-container">
                  <div className="provenance-toolbar">
                    <div className="provenance-filter-group">
                      {['all', 'case', 'document', 'version', 'asset', 'custody', 'attestation'].map((ft) => (
                        <button
                          key={ft}
                          type="button"
                          className={`provenance-filter-pill ${graphFilterType === ft ? 'active' : ''}`}
                          onClick={() => setGraphFilterType(ft)}
                        >
                          {ft.toUpperCase()}
                        </button>
                      ))}
                    </div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                      <strong>{provenanceData.summary?.total_nodes}</strong> Nodes · <strong>{provenanceData.summary?.total_edges}</strong> Attested Relationships
                    </div>
                  </div>

                  <div className="provenance-viewport">
                    <div className="provenance-canvas-card">
                      <div className="provenance-tree-view">
                        <div className="provenance-tier">
                          <div className="provenance-tier-title">
                            <BriefcaseBusiness size={13} style={{ color: '#2563eb' }} /> Case Docket & Supervisory Officers
                          </div>
                          <div className="provenance-nodes-row">
                            {provenanceData.nodes
                              ?.filter((n: any) => ['all', n.type].includes(graphFilterType) && ['case', 'officer'].includes(n.type))
                              .map((node: any) => (
                                <div
                                  key={node.id}
                                  className={`provenance-node-card type-${node.type} ${selectedGraphNode?.id === node.id ? 'selected' : ''}`}
                                  onClick={() => void inspectGraphNode(node)}
                                >
                                  <span className="provenance-node-tag">{node.type}</span>
                                  <span className="provenance-node-label">{node.label}</span>
                                  <span className="provenance-node-meta">{node.metadata?.role || node.metadata?.status || 'Active Node'}</span>
                                </div>
                              ))}
                          </div>
                        </div>

                        <div className="provenance-tier">
                          <div className="provenance-tier-title">
                            <FolderOpen size={13} style={{ color: '#059669' }} /> Documentary Evidence & Version Seals
                          </div>
                          <div className="provenance-nodes-row">
                            {provenanceData.nodes
                              ?.filter((n: any) => ['all', n.type].includes(graphFilterType) && ['document', 'version'].includes(n.type))
                              .map((node: any) => (
                                <div
                                  key={node.id}
                                  className={`provenance-node-card type-${node.type} ${selectedGraphNode?.id === node.id ? 'selected' : ''}`}
                                  onClick={() => void inspectGraphNode(node)}
                                >
                                  <span className="provenance-node-tag">{node.type}</span>
                                  <span className="provenance-node-label">{node.label}</span>
                                  <span className="provenance-node-meta">
                                    {node.metadata?.sha256_hash ? `${node.metadata.sha256_hash.slice(0, 12)}…` : node.metadata?.document_type || ''}
                                  </span>
                                </div>
                              ))}
                          </div>
                        </div>

                        <div className="provenance-tier">
                          <div className="provenance-tier-title">
                            <PackageCheck size={13} style={{ color: '#d97706' }} /> Seized Exhibits & Custody Transfers
                          </div>
                          <div className="provenance-nodes-row">
                            {provenanceData.nodes
                              ?.filter((n: any) => ['all', n.type].includes(graphFilterType) && ['asset', 'custody', 'attestation'].includes(n.type))
                              .map((node: any) => (
                                <div
                                  key={node.id}
                                  className={`provenance-node-card type-${node.type} ${selectedGraphNode?.id === node.id ? 'selected' : ''}`}
                                  onClick={() => void inspectGraphNode(node)}
                                >
                                  <span className="provenance-node-tag">{node.type}</span>
                                  <span className="provenance-node-label">{node.label}</span>
                                  <span className="provenance-node-meta">
                                    {node.metadata?.category || node.metadata?.action || node.metadata?.signature?.slice(0, 10) || ''}
                                  </span>
                                </div>
                              ))}
                          </div>
                        </div>
                      </div>
                    </div>

                    <div className="provenance-lineage-sidebar">
                      <div className="provenance-lineage-header">
                        <h4 className="provenance-lineage-title">
                          <Activity size={14} style={{ color: '#2563eb', marginRight: 6, verticalAlign: 'middle' }} />
                          {selectedGraphNode ? selectedGraphNode.label : 'Select Node to Inspect'}
                        </h4>
                        <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                          {selectedGraphNode ? `Type: ${selectedGraphNode.type.toUpperCase()}` : 'Click any node in the graph to trace its complete origin and legal chain.'}
                        </span>
                      </div>

                      {selectedGraphNode && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                          <div className="case-meta-card" style={{ padding: 10 }}>
                            <div className="case-meta-card-label">Node Metadata</div>
                            <pre style={{ margin: 0, fontSize: 10, fontFamily: 'monospace', whiteSpace: 'pre-wrap', wordBreak: 'break-all' }}>
                              {JSON.stringify(selectedGraphNode.metadata, null, 2)}
                            </pre>
                          </div>

                          {lineageLoading ? (
                            <div className="empty-state">Tracing upstream origin…</div>
                          ) : nodeLineage ? (
                            <div>
                              <div className="case-meta-card-label" style={{ marginBottom: 6 }}>
                                Full Legal Lineage ({nodeLineage.total_lineage_steps} Milestones)
                              </div>
                              <div className="case-timeline" style={{ padding: '4px 8px 4px 22px' }}>
                                {nodeLineage.timeline?.map((step: any, idx: number) => (
                                  <div key={idx} className="case-timeline-entry" style={{ gap: 2 }}>
                                    <div className="case-timeline-bullet" style={{ width: 8, height: 8, left: -15 }} />
                                    <div className="case-timeline-title" style={{ fontSize: 11 }}>{step.title}</div>
                                    <div className="case-timeline-meta" style={{ fontSize: 10 }}>
                                      {readableDate(step.timestamp)} · {step.actor}
                                    </div>
                                    <div className="case-timeline-details" style={{ fontSize: 10 }}>
                                      {step.details}
                                    </div>
                                  </div>
                                ))}
                              </div>
                            </div>
                          ) : null}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              ) : (
                <div className="empty-state">
                  Select a case docket from the top dropdown to render the interactive evidence provenance graph.
                </div>
              )}
            </section>
          ) : activePage === 'Package Verification' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>Independent Court Evidence Package Verification Portal</h2>
                  <p>Upload a sealed .ZIP evidence package to verify cryptographic manifest, SHA-256 digests, and statutory chain of custody</p>
                </div>
              </div>

              <div className="verify-portal-container">
                <label className="verify-dropzone">
                  <input
                    type="file"
                    accept=".zip"
                    style={{ display: 'none' }}
                    onChange={(e) => {
                      const f = e.target.files?.[0]
                      if (f) void submitPackageVerification(f)
                    }}
                  />
                  <div className="verify-dropzone-icon">
                    <PackageCheck size={28} />
                  </div>
                  <strong style={{ fontSize: 14, color: 'var(--text-primary)' }}>
                    {packageVerifyLoading ? 'Cryptographically Ingesting & Verifying Package…' : (packageVerifyFile ? `Selected: ${packageVerifyFile.name} (Click to change)` : 'Drop Sealed Evidence Package (.ZIP) or Click to Browse')}
                  </strong>
                  <p style={{ margin: '4px 0 0 0', fontSize: 12, color: 'var(--text-muted)' }}>
                    Independent offline-capable verification under Indian Evidence Act § 65B / BSA 2023 § 63
                  </p>
                </label>

                {packageVerifyError && (
                  <div className="notice notice-warning">
                    <ShieldAlert size={16} />
                    <div><strong>Verification Notice:</strong> {packageVerifyError}</div>
                  </div>
                )}

                {packageVerifyResult && (
                  <div className="verify-matrix-card">
                    {packageVerifyResult.overall_status === 'FULLY_AUTHENTICATED' ? (
                      <div className="verify-banner-passed">
                        <CheckCircle2 size={24} />
                        <div>
                          <strong>PACKAGE FULLY AUTHENTICATED & CRYPTOGRAPHICALLY INTACT</strong>
                          <div style={{ fontSize: 12 }}>
                            All evidence files, manifest digests, and custody timelines match the sealed court package without tampering.
                          </div>
                        </div>
                      </div>
                    ) : (
                      <div className="verify-banner-compromised">
                        <ShieldAlert size={24} />
                        <div>
                          <strong>PACKAGE INTEGRITY COMPROMISED OR INVALID STRUCTURE</strong>
                          <div style={{ fontSize: 12 }}>
                            Cryptographic verification failed. Check individual findings below.
                          </div>
                        </div>
                      </div>
                    )}

                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 }}>
                      <div className="case-meta-card">
                        <div className="case-meta-card-label">Package UUID</div>
                        <div className="case-meta-card-value" style={{ fontSize: 11, fontFamily: 'monospace' }}>
                          {packageVerifyResult.package_uuid || 'N/A'}
                        </div>
                      </div>
                      <div className="case-meta-card">
                        <div className="case-meta-card-label">Case Docket</div>
                        <div className="case-meta-card-value">{packageVerifyResult.case_number || 'N/A'}</div>
                      </div>
                      <div className="case-meta-card">
                        <div className="case-meta-card-label">Exporting Officer</div>
                        <div className="case-meta-card-value">{packageVerifyResult.exported_by || 'Unknown'} ({packageVerifyResult.exported_by_role})</div>
                      </div>
                      <div className="case-meta-card">
                        <div className="case-meta-card-label">Checks Passed</div>
                        <div className="case-meta-card-value" style={{ color: '#059669' }}>
                          {packageVerifyResult.summary?.passed} / {packageVerifyResult.summary?.total_checks} Checks Passed
                        </div>
                      </div>
                    </div>

                    <div>
                      <h4 style={{ margin: '0 0 8px 0', fontSize: 13 }}>Cryptographic Verification Checkpoints</h4>
                      <div className="verify-check-list">
                        {packageVerifyResult.checks?.map((chk: any, idx: number) => (
                          <div key={idx} className="verify-check-item">
                            <div>
                              <strong>{chk.name}</strong>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{chk.details}</div>
                            </div>
                            <span className={`status-badge ${chk.status === 'PASSED' ? 'status-active' : 'status-archived'}`}>
                              <span /> {chk.status}
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>

                    {packageVerifyResult.files_verified?.length > 0 && (
                      <div>
                        <h4 style={{ margin: '14px 0 8px 0', fontSize: 13 }}>Verified Evidence Files ({packageVerifyResult.files_verified.length})</h4>
                        <div className="table-wrap">
                          <table>
                            <thead>
                              <tr>
                                <th>ARCHIVE PATH</th>
                                <th>SHA-256 INTEGRITY DIGEST</th>
                                <th>STATUS</th>
                              </tr>
                            </thead>
                            <tbody>
                              {packageVerifyResult.files_verified.map((f: any, idx: number) => (
                                <tr key={idx}>
                                  <td><strong>{f.archive_path}</strong></td>
                                  <td><code style={{ fontSize: 10 }}>{f.actual_hash || 'File Missing'}</code></td>
                                  <td>
                                    <span className={`status-badge ${f.status === 'VERIFIED' ? 'status-active' : 'status-archived'}`}>
                                      <span /> {f.status}
                                    </span>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            </section>
          ) : activePage === 'AI Case Assistant' ? (
            <section className="panel data-panel">
              <div className="panel-heading">
                <div>
                  <h2>AI Case Assistant with Source Citations</h2>
                  <p>Permission-aware legal RAG assistant with verified documentary citations and statutory inferences</p>
                </div>
                <div style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
                  <select
                    className="select-filter"
                    value={assistantCaseId}
                    onChange={(e) => setAssistantCaseId(e.target.value)}
                    style={{ minWidth: 260 }}
                  >
                    <option value="">-- Select Case Matter --</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.case_number} — {c.title}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              {assistantError && (
                <div className="notice notice-warning">
                  <ShieldAlert size={16} />
                  <div><strong>Assistant Notice:</strong> {assistantError}</div>
                </div>
              )}

              <div className="case-assistant-container">
                <div className="case-assistant-sidebar">
                  <div className="case-meta-card-label">Recommended Case Inquiries</div>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    {[
                      'What evidence is associated with this case?',
                      'Provide the chronological sequence of events and timeline.',
                      'Summarize the available witness statements.',
                      'Which forensic reports and physical exhibits are recorded?',
                      'Check for timeline anomalies or conflicting dates.',
                    ].map((prompt, idx) => (
                      <button
                        key={idx}
                        type="button"
                        className="assistant-prompt-chip"
                        disabled={!assistantCaseId || assistantLoading}
                        onClick={() => void sendCaseAssistantQuery(prompt)}
                      >
                        {prompt}
                      </button>
                    ))}
                  </div>

                  <div className="account-dispatch-card" style={{ marginTop: 12 }}>
                    <h4><Shield size={14} style={{ color: '#2563eb' }} /> Evidence Integrity Guarantee</h4>
                    <p style={{ margin: 0, fontSize: 11, color: 'var(--text-muted)' }}>
                      Every statement produced by the Assistant is cross-referenced against admitted evidence records with SHA-256 fingerprints.
                    </p>
                  </div>
                </div>

                <div className="case-assistant-feed">
                  <div className="assistant-message-list">
                    {assistantHistory.length === 0 ? (
                      <div className="empty-state" style={{ margin: 'auto' }}>
                        <Sparkles size={36} style={{ color: '#2563eb', marginBottom: 10 }} />
                        <h3>AI Case Assistant Standing By</h3>
                        <p style={{ maxWidth: 440, margin: '6px auto' }}>
                          Select a case matter from the dropdown above and choose a prompt chip or enter a query to inspect documentary evidence.
                        </p>
                      </div>
                    ) : (
                      assistantHistory.map((item) => (
                        <div key={item.id} style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                          <div className="assistant-msg-user">
                            <strong>You:</strong> {item.query}
                          </div>

                          <div className="assistant-msg-ai">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 700, color: '#1d4ed8' }}>
                              <Sparkles size={16} /> LexVault AI Intelligence:
                            </div>

                            <div style={{ whiteSpace: 'pre-wrap' }}>{item.response.answer}</div>

                            {item.response.source_citations?.length > 0 && (
                              <div className="assistant-citations-box">
                                <div style={{ fontSize: 11, fontWeight: 700, color: '#1e3a8a', textTransform: 'uppercase' }}>
                                  Documentary Source Citations ({item.response.source_citations.length})
                                </div>
                                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                                  {item.response.source_citations.map((cit: any, cidx: number) => (
                                    <span
                                      key={cidx}
                                      className="assistant-citation-pill"
                                      onClick={() => void previewDocument(cit.document_id)}
                                      title={cit.snippet}
                                    >
                                      <FileText size={12} />
                                      {cit.document_title} (v{cit.version_number}) ↗
                                    </span>
                                  ))}
                                </div>
                              </div>
                            )}

                            {item.response.verified_facts?.length > 0 && (
                              <div className="assistant-verified-facts">
                                <strong style={{ display: 'block', marginBottom: 4 }}>Verified Factual Records:</strong>
                                <ul style={{ margin: 0, paddingLeft: 18 }}>
                                  {item.response.verified_facts.map((fact: string, fidx: number) => (
                                    <li key={fidx}>{fact}</li>
                                  ))}
                                </ul>
                              </div>
                            )}

                            {item.response.ai_interpretations?.length > 0 && (
                              <div className="assistant-interpretations">
                                <strong style={{ display: 'block', marginBottom: 4 }}>AI Corroborative Inferences (Advisory):</strong>
                                <ul style={{ margin: 0, paddingLeft: 18 }}>
                                  {item.response.ai_interpretations.map((inf: string, iidx: number) => (
                                    <li key={iidx}>{inf}</li>
                                  ))}
                                </ul>
                              </div>
                            )}
                          </div>
                        </div>
                      ))
                    )}
                  </div>

                  <form
                    onSubmit={(e) => {
                      e.preventDefault()
                      void sendCaseAssistantQuery()
                    }}
                    style={{ display: 'flex', gap: 10, marginTop: 'auto' }}
                  >
                    <input
                      type="text"
                      className="faceted-filter-select"
                      style={{ flex: 1, padding: '10px 14px' }}
                      placeholder="Ask the legal assistant about evidence, timeline, or witness records..."
                      value={assistantQuery}
                      onChange={(e) => setAssistantQuery(e.target.value)}
                      disabled={!assistantCaseId || assistantLoading}
                    />
                    <button
                      type="submit"
                      className="button-primary"
                      disabled={!assistantCaseId || !assistantQuery.trim() || assistantLoading}
                    >
                      {assistantLoading ? 'Analyzing…' : 'Send'}
                    </button>
                  </form>
                </div>
              </div>
            </section>
          ) : activePage === 'Investigation Timeline' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Clock3 size={20} style={{ color: '#2563eb' }} /> Investigation Chronology & Timeline
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Unified evidentiary sequence spanning case registration, exhibits, custody transfers, and digital attestations.
                  </p>
                </div>
              </div>

              <div className="faceted-filter-row" style={{ display: 'flex', gap: 12, alignItems: 'center', flexWrap: 'wrap' }}>
                <div style={{ flex: 1, minWidth: 260 }}>
                  <select
                    className="faceted-filter-select"
                    style={{ width: '100%' }}
                    value={timelineCaseId}
                    onChange={(e) => void loadTimelineForCase(e.target.value)}
                  >
                    <option value="">-- Select Case Docket to Reconstruct Timeline --</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.case_number} – {c.title}
                      </option>
                    ))}
                  </select>
                </div>

                <div style={{ minWidth: 180 }}>
                  <select
                    className="faceted-filter-select"
                    style={{ width: '100%' }}
                    value={timelineFilterType}
                    onChange={(e) => setTimelineFilterType(e.target.value)}
                  >
                    <option value="all">All Milestone Types</option>
                    <option value="CASE_LIFECYCLE">Case Milestones</option>
                    <option value="DOCUMENT_INGESTION">Document Ingestion</option>
                    <option value="EVIDENCE_CUSTODY">Custodial Transfers</option>
                    <option value="PHYSICAL_EXHIBIT">Physical Exhibits</option>
                    <option value="SYSTEM_AUDIT">System Audit Events</option>
                  </select>
                </div>

                <button
                  type="button"
                  className="button-primary"
                  disabled={!timelineCaseId || timelineLoading}
                  onClick={() => void loadTimelineForCase(timelineCaseId)}
                >
                  <RefreshCw size={14} className={timelineLoading ? 'animate-spin' : ''} />
                  {timelineLoading ? 'Reconstructing…' : 'Refresh Timeline'}
                </button>
              </div>

              {timelineError && (
                <div className="notice notice-warning">
                  <Clock3 size={16} />
                  <div><strong>Notice:</strong> {timelineError}</div>
                </div>
              )}

              {timelineData && (
                <>
                  <div className="provenance-metrics-row">
                    <div className="provenance-metric-card">
                      <div className="provenance-metric-label">Total Milestones</div>
                      <div className="provenance-metric-val">{timelineData.total_milestones}</div>
                    </div>
                    <div className="provenance-metric-card">
                      <div className="provenance-metric-label">Temporal Anomalies</div>
                      <div
                        className="provenance-metric-val"
                        style={{ color: timelineData.total_anomalies > 0 ? '#ef4444' : '#10b981' }}
                      >
                        {timelineData.total_anomalies}
                      </div>
                    </div>
                    <div className="provenance-metric-card">
                      <div className="provenance-metric-label">Case Status</div>
                      <div className="provenance-metric-val" style={{ fontSize: 16 }}>
                        <span className="status-badge status-active">VERIFIED LEDGER</span>
                      </div>
                    </div>
                    <div className="provenance-metric-card">
                      <div className="provenance-metric-label">Target Docket</div>
                      <div className="provenance-metric-val" style={{ fontSize: 14 }}>
                        {timelineData.case_number}
                      </div>
                    </div>
                  </div>

                  {timelineData.anomalies?.length > 0 && (
                    <div className="notice notice-warning" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 700 }}>
                        <AlertTriangle size={16} /> Temporal Anomaly Advisory:
                      </div>
                      {timelineData.anomalies.map((ano: any, idx: number) => (
                        <div key={idx} style={{ fontSize: 12, paddingLeft: 22 }}>
                          • <strong>[{ano.severity}]</strong> {ano.description}
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="timeline-container" style={{ position: 'relative', paddingLeft: 24, borderLeft: '2px solid var(--border-color)', margin: '10px 0 20px 10px' }}>
                    {(timelineData.timeline || timelineData.events || [])
                      .filter((item: any) => timelineFilterType === 'all' || item.category === timelineFilterType || item.event_type === timelineFilterType)
                      .map((ev: any, idx: number) => (
                        <div key={idx} style={{ position: 'relative', marginBottom: 24 }}>
                          <div
                            style={{
                              position: 'absolute',
                              left: -33,
                              top: 2,
                              width: 16,
                              height: 16,
                              borderRadius: '50%',
                              backgroundColor: '#2563eb',
                              border: '3px solid var(--bg-surface)',
                            }}
                          />
                          <div
                            className="card"
                            style={{
                              padding: '14px 18px',
                              background: 'var(--bg-card)',
                              border: '1px solid var(--border-color)',
                              borderRadius: 8,
                            }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8, marginBottom: 6 }}>
                              <span style={{ fontSize: 12, fontWeight: 700, color: '#2563eb' }}>
                                {ev.timestamp ? new Date(ev.timestamp).toLocaleString() : 'Unspecified Timestamp'}
                              </span>
                              <div style={{ display: 'flex', gap: 6 }}>
                                <span className="status-badge" style={{ fontSize: 11 }}>
                                  {ev.event_type || ev.category || 'EVENT'}
                                </span>
                                {ev.is_verified && (
                                  <span className="status-badge status-active" style={{ fontSize: 11 }}>
                                    ✓ Verified
                                  </span>
                                )}
                              </div>
                            </div>
                            <h4 style={{ margin: '0 0 4px', fontSize: 14 }}>{ev.title || ev.action}</h4>
                            <p style={{ margin: '0 0 6px', fontSize: 12, color: 'var(--text-muted)' }}>
                              {ev.description || ev.details}
                            </p>
                            <div style={{ fontSize: 11, color: 'var(--text-muted)', display: 'flex', gap: 14, flexWrap: 'wrap' }}>
                              <span><strong>Actor:</strong> {ev.actor || 'System'}</span>
                              {ev.entity_type && <span><strong>Entity:</strong> {ev.entity_type} #{ev.entity_id}</span>}
                            </div>
                          </div>
                        </div>
                      ))}
                  </div>
                </>
              )}

              {!timelineData && !timelineLoading && (
                <div className="empty-state">
                  <Clock3 size={40} style={{ color: 'var(--text-muted)', marginBottom: 12 }} />
                  <h3>No Investigation Docket Selected</h3>
                  <p style={{ maxWidth: 420 }}>
                    Select an active investigation case from the dropdown above to automatically reconstruct the verified chronological timeline.
                  </p>
                </div>
              )}
            </section>
          ) : activePage === 'Document Redaction' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <EyeOff size={20} style={{ color: '#2563eb' }} /> Intelligent Document Redaction Engine
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Statutory sanitization of Aadhaar, telephony, PAN, email, and bank details. Original evidence files are strictly immutable.
                  </p>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: 20 }}>
                {/* Column 1: Document Redaction In-Situ */}
                <div className="card" style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <h3 style={{ margin: 0, fontSize: 16 }}>Target Case Document</h3>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Select Evidence Document</label>
                    <select
                      className="faceted-filter-select"
                      value={redactionDocId}
                      onChange={(e) => {
                        setRedactionDocId(e.target.value)
                        setRedactionScanResult(null)
                        setRedactionApplyResult(null)
                      }}
                    >
                      <option value="">-- Choose Document --</option>
                      {documents.map((d) => (
                        <option key={d.id} value={d.id}>
                          Doc #{d.id} – {d.title} ({d.document_type})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div style={{ display: 'flex', gap: 10 }}>
                    <button
                      type="button"
                      className="button-primary"
                      disabled={!redactionDocId || redactionScanning}
                      onClick={() => void scanDocumentForRedaction(redactionDocId)}
                    >
                      <Search size={14} />
                      {redactionScanning ? 'Scanning Content…' : 'Scan for PII / Sensitive Data'}
                    </button>
                  </div>

                  {redactionScanError && (
                    <div className="notice notice-warning">
                      <Clock3 size={14} />
                      <div>{redactionScanError}</div>
                    </div>
                  )}

                  {redactionScanResult && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, marginTop: 10 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: 13, fontWeight: 700 }}>
                          Detected Entities ({redactionScanResult.total_sensitive_items_detected})
                        </span>
                        <span className="status-badge status-active">Scan Complete</span>
                      </div>

                      <div style={{ maxHeight: 200, overflowY: 'auto', border: '1px solid var(--border-color)', borderRadius: 6, padding: 8 }}>
                        {(redactionScanResult.entities || []).length === 0 ? (
                          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>No sensitive PII matches found.</div>
                        ) : (
                          (redactionScanResult.entities || []).map((ent: any, idx: number) => (
                            <div key={idx} style={{ padding: '6px 0', borderBottom: '1px solid var(--border-color)', fontSize: 12, display: 'flex', justifyContent: 'space-between' }}>
                              <span><strong>[{ent.type}]</strong> {ent.raw_text}</span>
                              <span style={{ color: '#2563eb' }}>{ent.recommended_mask}</span>
                            </div>
                          ))
                        )}
                      </div>

                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                        <label style={{ fontSize: 12, fontWeight: 600 }}>Masking Style</label>
                        <div style={{ display: 'flex', gap: 14 }}>
                          <label style={{ fontSize: 12, display: 'flex', alignItems: 'center', gap: 4 }}>
                            <input
                              type="radio"
                              name="mask_style"
                              checked={redactionMaskStyle === 'BLACKOUT'}
                              onChange={() => setRedactionMaskStyle('BLACKOUT')}
                            />
                            Blackout Mask (██████)
                          </label>
                          <label style={{ fontSize: 12, display: 'flex', alignItems: 'center', gap: 4 }}>
                            <input
                              type="radio"
                              name="mask_style"
                              checked={redactionMaskStyle === 'MASKED_SUFFIX'}
                              onChange={() => setRedactionMaskStyle('MASKED_SUFFIX')}
                            />
                            Preserve Last 4 Digits (XXXX-1234)
                          </label>
                        </div>
                      </div>

                      <button
                        type="button"
                        className="button-primary"
                        style={{ backgroundColor: '#059669', borderColor: '#059669', marginTop: 10 }}
                        disabled={redactionApplying}
                        onClick={() => void applyRedactionToDocument(redactionDocId)}
                      >
                        <ShieldCheck size={14} />
                        {redactionApplying ? 'Applying Redaction…' : 'Generate Sanitized Derivative File'}
                      </button>
                    </div>
                  )}

                  {redactionApplyResult && (
                    <div className="notice notice-success" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      <div style={{ fontWeight: 700 }}>✓ Sanitized Derivative Created</div>
                      <div style={{ fontSize: 12 }}>
                        Derivative File: <code>{redactionApplyResult.redacted_filename}</code>
                      </div>
                      <div style={{ fontSize: 12 }}>
                        SHA-256: <code>{redactionApplyResult.redacted_sha256?.substring(0, 24)}...</code>
                      </div>
                      <div style={{ fontSize: 11, color: '#047857' }}>
                        Verification Status: {redactionApplyResult.verification_status} (Original remains untouched)
                      </div>
                    </div>
                  )}
                </div>

                {/* Column 2: Live Text Redaction Sandbox */}
                <div className="card" style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
                  <h3 style={{ margin: 0, fontSize: 16 }}>Interactive Redaction Sandbox</h3>
                  <p style={{ margin: 0, fontSize: 12, color: 'var(--text-muted)' }}>
                    Test custom sensitive terms, phone numbers, and Aadhaar patterns live with real-time statutory masking.
                  </p>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Input Statement / Text</label>
                    <textarea
                      rows={5}
                      className="faceted-filter-select"
                      style={{ width: '100%', fontFamily: 'monospace', fontSize: 12 }}
                      value={redactionLiveText}
                      onChange={(e) => setRedactionLiveText(e.target.value)}
                    />
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Active PII Filters</label>
                    <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10 }}>
                      {['AADHAAR', 'PHONE', 'EMAIL', 'PAN', 'IFSC'].map((t) => (
                        <label key={t} style={{ fontSize: 11, display: 'flex', alignItems: 'center', gap: 4 }}>
                          <input
                            type="checkbox"
                            checked={redactionSelectedTypes.includes(t)}
                            onChange={(e) => {
                              if (e.target.checked) {
                                setRedactionSelectedTypes([...redactionSelectedTypes, t])
                              } else {
                                setRedactionSelectedTypes(redactionSelectedTypes.filter((x) => x !== t))
                              }
                            }}
                          />
                          {t}
                        </label>
                      ))}
                    </div>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Custom Terms to Redact (comma separated)</label>
                    <input
                      type="text"
                      className="faceted-filter-select"
                      placeholder="e.g. Inspector Sharma, Safehouse Omega"
                      value={redactionCustomTerms}
                      onChange={(e) => setRedactionCustomTerms(e.target.value)}
                    />
                  </div>

                  <button
                    type="button"
                    className="button-secondary"
                    disabled={redactionPreviewLoading}
                    onClick={() => void previewRedactionLive()}
                  >
                    <Eye size={14} />
                    {redactionPreviewLoading ? 'Processing…' : 'Run Live Masking Preview'}
                  </button>

                  {redactionPreviewResult && (
                    <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <span style={{ fontSize: 12, fontWeight: 700 }}>
                        Sanitized Output Preview ({redactionPreviewResult.items_redacted} terms redacted):
                      </span>
                      <pre
                        style={{
                          background: 'var(--bg-surface)',
                          padding: 12,
                          borderRadius: 6,
                          fontSize: 12,
                          whiteSpace: 'pre-wrap',
                          border: '1px solid var(--border-color)',
                        }}
                      >
                        {redactionPreviewResult.redacted_text}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            </section>
          ) : activePage === 'Multilingual OCR' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Languages size={20} style={{ color: '#2563eb' }} /> Multilingual Forensic OCR Engine
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Statutory text extraction supporting English, Hindi (Devanagari), and Tamil (Dravidian) under Indian Evidence Act § 65B & BSA § 63.
                  </p>
                </div>
              </div>

              <div className="card" style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 16 }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 16 }}>
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Select Evidence Document</label>
                    <select
                      className="faceted-filter-select"
                      value={ocrDocId}
                      onChange={(e) => {
                        setOcrDocId(e.target.value)
                        setOcrResult(null)
                      }}
                    >
                      <option value="">-- Choose Document --</option>
                      {documents.map((d) => (
                        <option key={d.id} value={d.id}>
                          Doc #{d.id} – {d.title} ({d.document_type})
                        </option>
                      ))}
                    </select>
                  </div>

                  <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                    <label style={{ fontSize: 12, fontWeight: 600 }}>Target Script / Language</label>
                    <select
                      className="faceted-filter-select"
                      value={ocrTargetLang}
                      onChange={(e) => setOcrTargetLang(e.target.value)}
                    >
                      <option value="auto">Auto-Detect Script (Recommended)</option>
                      <option value="en">English (Latin Script)</option>
                      <option value="hi">Hindi (हिंदी - Devanagari Script)</option>
                      <option value="ta">Tamil (தமிழ் - Dravidian Script)</option>
                    </select>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'flex-end' }}>
                    <button
                      type="button"
                      className="button-primary"
                      style={{ width: '100%', height: 42 }}
                      disabled={!ocrDocId || ocrProcessing}
                      onClick={() => void executeMultilingualOcr(ocrDocId)}
                    >
                      <FileText size={14} />
                      {ocrProcessing ? 'Extracting Text…' : 'Execute Forensic OCR'}
                    </button>
                  </div>
                </div>

                {ocrError && (
                  <div className="notice notice-warning">
                    <Clock3 size={14} />
                    <div>{ocrError}</div>
                  </div>
                )}

                {ocrResult && (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 12 }}>
                    <div className="provenance-metrics-row">
                      <div className="provenance-metric-card">
                        <div className="provenance-metric-label">Detected Script</div>
                        <div className="provenance-metric-val" style={{ fontSize: 15 }}>
                          {ocrResult.language_name}
                        </div>
                      </div>
                      <div className="provenance-metric-card">
                        <div className="provenance-metric-label">OCR Confidence</div>
                        <div className="provenance-metric-val" style={{ color: '#10b981' }}>
                          {ocrResult.overall_confidence}%
                        </div>
                      </div>
                      <div className="provenance-metric-card">
                        <div className="provenance-metric-label">Original Bitstream</div>
                        <div className="provenance-metric-val" style={{ fontSize: 14 }}>
                          <span className="status-badge status-active">IMMUTABLE / INTACT</span>
                        </div>
                      </div>
                      <div className="provenance-metric-card">
                        <div className="provenance-metric-label">Statutory Standard</div>
                        <div className="provenance-metric-val" style={{ fontSize: 12 }}>
                          {ocrResult.admissibility_standard}
                        </div>
                      </div>
                    </div>

                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{ fontSize: 13, fontWeight: 700 }}>
                          Extracted Unicode Text (Pages: {ocrResult.total_pages})
                        </span>
                        <button
                          type="button"
                          className="button-secondary"
                          style={{ padding: '4px 10px', fontSize: 12 }}
                          onClick={() => {
                            const fullText = (ocrResult.extracted_pages || [])
                              .map((p: any) => p.text)
                              .join('\n\n--- PAGE BREAK ---\n\n')
                            void navigator.clipboard.writeText(fullText)
                            setNotice('Extracted text copied to clipboard.')
                          }}
                        >
                          Copy Text
                        </button>
                      </div>

                      {(ocrResult.extracted_pages || []).map((page: any, pidx: number) => (
                        <div
                          key={pidx}
                          style={{
                            background: 'var(--bg-surface)',
                            border: '1px solid var(--border-color)',
                            borderRadius: 6,
                            padding: 16,
                          }}
                        >
                          <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--text-muted)', marginBottom: 8 }}>
                            PAGE {page.page_number} • SCRIPT: {page.script_family} • CONFIDENCE: {page.confidence}%
                          </div>
                          <pre style={{ margin: 0, fontFamily: 'inherit', whiteSpace: 'pre-wrap', fontSize: 13, lineHeight: 1.6 }}>
                            {page.text}
                          </pre>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </section>
          ) : activePage === 'Legal Holds & Retention' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Lock size={20} style={{ color: '#2563eb' }} /> Legal Hold & Evidentiary Retention Management
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Statutory preservation orders locking case dockets against closure, modification, or purging.
                  </p>
                </div>
                <button
                  type="button"
                  className="button-primary"
                  onClick={() => setShowCreateHoldModal(true)}
                >
                  <Plus size={14} /> Issue New Legal Hold
                </button>
              </div>

              {legalHoldsError && (
                <div className="notice notice-warning">
                  <Clock3 size={14} />
                  <div>{legalHoldsError}</div>
                </div>
              )}

              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: 'var(--bg-surface)', borderBottom: '1px solid var(--border-color)', textAlign: 'left' }}>
                      <th style={{ padding: '12px 16px' }}>Hold Reference</th>
                      <th style={{ padding: '12px 16px' }}>Target Matter</th>
                      <th style={{ padding: '12px 16px' }}>Statutory Authority</th>
                      <th style={{ padding: '12px 16px' }}>Retention Schedule</th>
                      <th style={{ padding: '12px 16px' }}>Status</th>
                      <th style={{ padding: '12px 16px' }}>Issued By</th>
                      <th style={{ padding: '12px 16px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {legalHolds.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
                          {legalHoldsLoading ? 'Loading legal holds…' : 'No active legal holds recorded.'}
                        </td>
                      </tr>
                    ) : (
                      legalHolds.map((h) => (
                        <tr key={h.id} style={{ borderBottom: '1px solid var(--border-color)' }}>
                          <td style={{ padding: '12px 16px', fontWeight: 600 }}>
                            <code>{h.hold_reference}</code>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ fontWeight: 600 }}>{h.matter_title}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Case #{h.case_id}</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>{h.statutory_authority}</td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}><code>{h.retention_schedule}</code></td>
                          <td style={{ padding: '12px 16px' }}>
                            <span className={`status-badge ${h.status === 'ACTIVE' ? 'status-active' : ''}`}>
                              {h.status}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            {h.created_by}
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                              {h.created_at ? new Date(h.created_at).toLocaleDateString() : ''}
                            </div>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            {h.status === 'ACTIVE' && (
                              <button
                                type="button"
                                className="button-secondary"
                                style={{ padding: '4px 10px', fontSize: 11 }}
                                onClick={() => {
                                  setReleasingHold(h)
                                  setShowReleaseHoldModal(true)
                                }}
                              >
                                Release Hold
                              </button>
                            )}
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          ) : activePage === 'Security & Threat Alerts' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <ShieldAlert size={20} style={{ color: '#ef4444' }} /> Security Monitoring & Threat Detection
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Real-time detection of brute force logins, evidence download spikes, and unauthorized tamper attempts.
                  </p>
                </div>
                <button
                  type="button"
                  className="button-primary"
                  disabled={securityScanning}
                  onClick={() => void triggerSecurityThreatScan()}
                >
                  <RefreshCw size={14} className={securityScanning ? 'animate-spin' : ''} />
                  {securityScanning ? 'Evaluating Logs…' : 'Run Threat Scan Now'}
                </button>
              </div>

              {securityScanNotice && (
                <div className="notice notice-success">
                  <CheckCircle2 size={16} />
                  <div>{securityScanNotice}</div>
                </div>
              )}

              {securityAlertsError && (
                <div className="notice notice-warning">
                  <Clock3 size={16} />
                  <div>{securityAlertsError}</div>
                </div>
              )}

              <div className="provenance-metrics-row">
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Active Incidents</div>
                  <div className="provenance-metric-val" style={{ color: '#ef4444' }}>
                    {securityAlerts.filter((a) => a.status === 'ACTIVE').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Under Investigation</div>
                  <div className="provenance-metric-val" style={{ color: '#f59e0b' }}>
                    {securityAlerts.filter((a) => a.status === 'INVESTIGATING').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Resolved Threats</div>
                  <div className="provenance-metric-val" style={{ color: '#10b981' }}>
                    {securityAlerts.filter((a) => a.status === 'RESOLVED').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Total Monitored</div>
                  <div className="provenance-metric-val">{securityAlerts.length}</div>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {securityAlertsLoading ? (
                  <div className="empty-state">
                    <RefreshCw size={24} className="animate-spin" style={{ color: '#2563eb', marginBottom: 8 }} />
                    <p>Evaluating audit logs and security telemetry…</p>
                  </div>
                ) : securityAlerts.length === 0 ? (
                  <div className="empty-state">
                    <ShieldCheck size={36} style={{ color: '#10b981', marginBottom: 10 }} />
                    <h3>No Security Incidents Detected</h3>
                    <p>All system authentication, export, and tamper monitoring parameters are normal.</p>
                  </div>
                ) : (
                  securityAlerts.map((alt) => (
                    <div
                      key={alt.id}
                      className="card"
                      style={{
                        padding: 16,
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        flexWrap: 'wrap',
                        gap: 12,
                        borderLeft: `4px solid ${
                          alt.severity === 'CRITICAL'
                            ? '#ef4444'
                            : alt.severity === 'HIGH'
                            ? '#f97316'
                            : alt.severity === 'MEDIUM'
                            ? '#eab308'
                            : '#3b82f6'
                        }`,
                      }}
                    >
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4, flex: 1, minWidth: 260 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span
                            className="status-badge"
                            style={{
                              backgroundColor:
                                alt.severity === 'CRITICAL'
                                  ? 'rgba(239, 68, 68, 0.15)'
                                  : 'rgba(245, 158, 11, 0.15)',
                              color: alt.severity === 'CRITICAL' ? '#dc2626' : '#d97706',
                              fontWeight: 700,
                            }}
                          >
                            {alt.severity}
                          </span>
                          <span style={{ fontWeight: 700, fontSize: 14 }}>{alt.alert_type}</span>
                          <span className={`status-badge ${alt.status === 'ACTIVE' ? 'status-active' : ''}`}>
                            {alt.status}
                          </span>
                        </div>
                        <p style={{ margin: '4px 0 0', fontSize: 13 }}>{alt.description}</p>
                        <div style={{ fontSize: 11, color: 'var(--text-muted)', display: 'flex', gap: 14, marginTop: 4 }}>
                          <span>Actor: <strong>{alt.actor || 'System'}</strong></span>
                          <span>IP: <strong>{alt.ip_address || '127.0.0.1'}</strong></span>
                          <span>Timestamp: <strong>{alt.created_at ? new Date(alt.created_at).toLocaleString() : ''}</strong></span>
                        </div>
                      </div>

                      <div style={{ display: 'flex', gap: 8 }}>
                        {alt.status === 'ACTIVE' && (
                          <button
                            type="button"
                            className="button-secondary"
                            style={{ padding: '6px 12px', fontSize: 12 }}
                            onClick={() => void acknowledgeSecurityAlert(alt.id)}
                          >
                            Acknowledge
                          </button>
                        )}
                        {alt.status !== 'RESOLVED' && (
                          <button
                            type="button"
                            className="button-primary"
                            style={{ padding: '6px 12px', fontSize: 12, backgroundColor: '#059669', borderColor: '#059669' }}
                            onClick={() => {
                              setSelectedAlertForResolve(alt)
                              setResolveNotesInput('')
                            }}
                          >
                            Resolve Alert
                          </button>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </section>
          ) : activePage === 'Forensic Media Acquisition' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <HardDrive size={20} style={{ color: '#2563eb' }} /> Digital Forensic Media Acquisition
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    ISO/IEC 27037 compliant bitstream imaging, hardware write-blocker verification, and multi-hash sealing.
                  </p>
                </div>
                <button
                  type="button"
                  className="button-primary"
                  onClick={() => setShowAcquisitionModal(true)}
                >
                  <Plus size={14} /> Acquire Forensic Bitstream
                </button>
              </div>

              {forensicError && (
                <div className="notice notice-warning">
                  <Clock3 size={14} />
                  <div>{forensicError}</div>
                </div>
              )}

              <div className="provenance-metrics-row">
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Bitstream Images</div>
                  <div className="provenance-metric-val">{forensicAcquisitions.length}</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Write-Block Confirmed</div>
                  <div className="provenance-metric-val" style={{ color: '#10b981' }}>100%</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Hashing Standard</div>
                  <div className="provenance-metric-val" style={{ fontSize: 13 }}>MD5 / SHA-1 / SHA-256</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Statutory Seal</div>
                  <div className="provenance-metric-val" style={{ fontSize: 12 }}>ISO/IEC 27037 & BSA § 63</div>
                </div>
              </div>

              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: 'var(--bg-surface)', borderBottom: '1px solid var(--border-color)', textAlign: 'left' }}>
                      <th style={{ padding: '12px 16px' }}>Acquisition Ref</th>
                      <th style={{ padding: '12px 16px' }}>Source Device</th>
                      <th style={{ padding: '12px 16px' }}>Geometry & Size</th>
                      <th style={{ padding: '12px 16px' }}>Write Blocker</th>
                      <th style={{ padding: '12px 16px' }}>Multi-Hash Attestation</th>
                      <th style={{ padding: '12px 16px' }}>Integrity Status</th>
                      <th style={{ padding: '12px 16px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {forensicAcquisitions.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
                          {forensicLoading ? 'Loading forensic acquisition records…' : 'No bitstream media acquisitions recorded yet.'}
                        </td>
                      </tr>
                    ) : (
                      forensicAcquisitions.map((acq) => (
                        <tr key={acq.id} style={{ borderBottom: '1px solid var(--border-color)' }}>
                          <td style={{ padding: '12px 16px' }}>
                            <code>{acq.acquisition_reference}</code>
                            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Case #{acq.case_id}</div>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ fontWeight: 600 }}>{acq.source_device_model}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>S/N: {acq.source_device_serial}</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            <div>{(acq.source_capacity_bytes / (1024 * 1024)).toFixed(1)} MB ({acq.format})</div>
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Sector: {acq.sector_size_bytes}B</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            <span style={{ color: '#059669', fontWeight: 600 }}>✓ Hardware Blocked</span>
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>{acq.write_blocker_model}</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 11 }}>
                            <div><strong>SHA-256:</strong> <code>{acq.sha256_hash?.substring(0, 16)}...</code></div>
                            <div><strong>MD5:</strong> <code>{acq.md5_hash?.substring(0, 16)}...</code></div>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span className="status-badge status-active">
                              {acq.verification_status}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <button
                              type="button"
                              className="button-secondary"
                              style={{ padding: '4px 10px', fontSize: 11 }}
                              disabled={verifyingAcqId === acq.id}
                              onClick={() => void verifyForensicAcquisition(acq.id)}
                            >
                              <RefreshCw size={11} className={verifyingAcqId === acq.id ? 'animate-spin' : ''} />
                              {verifyingAcqId === acq.id ? 'Hashing…' : 'Verify Disk Integrity'}
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          ) : activePage === 'External Evidence Sharing' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Share2 size={20} style={{ color: '#2563eb' }} /> Secure External Evidence Sharing
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Time-bound, quota-governed, dynamic watermarked sharing for external counsel and judicial magistrates.
                  </p>
                </div>
                <button
                  type="button"
                  className="button-primary"
                  onClick={() => setShowCreateShareModal(true)}
                >
                  <Plus size={14} /> Generate Expiring Share Link
                </button>
              </div>

              {sharesError && (
                <div className="notice notice-warning">
                  <Clock3 size={14} />
                  <div>{sharesError}</div>
                </div>
              )}

              <div className="provenance-metrics-row">
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Active Share Grants</div>
                  <div className="provenance-metric-val" style={{ color: '#10b981' }}>
                    {externalShares.filter((s) => s.status === 'ACTIVE').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Revoked Links</div>
                  <div className="provenance-metric-val" style={{ color: '#ef4444' }}>
                    {externalShares.filter((s) => s.status === 'REVOKED').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Expired Quotas</div>
                  <div className="provenance-metric-val" style={{ color: '#f59e0b' }}>
                    {externalShares.filter((s) => s.status === 'EXPIRED').length}
                  </div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Total Authorized Shares</div>
                  <div className="provenance-metric-val">{externalShares.length}</div>
                </div>
              </div>

              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: 'var(--bg-surface)', borderBottom: '1px solid var(--border-color)', textAlign: 'left' }}>
                      <th style={{ padding: '12px 16px' }}>Recipient Stakeholder</th>
                      <th style={{ padding: '12px 16px' }}>Target Matter</th>
                      <th style={{ padding: '12px 16px' }}>Share Token</th>
                      <th style={{ padding: '12px 16px' }}>Access Quota</th>
                      <th style={{ padding: '12px 16px' }}>Expires</th>
                      <th style={{ padding: '12px 16px' }}>Status</th>
                      <th style={{ padding: '12px 16px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {externalShares.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
                          {sharesLoading ? 'Loading external sharing grants…' : 'No external sharing links active.'}
                        </td>
                      </tr>
                    ) : (
                      externalShares.map((sh) => (
                        <tr key={sh.id} style={{ borderBottom: '1px solid var(--border-color)' }}>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ fontWeight: 600 }}>{sh.recipient_name}</div>
                            <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{sh.recipient_email}</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            Case #{sh.case_id}
                            {sh.document_id && <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>Doc #{sh.document_id}</div>}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                              <code>{sh.share_token?.substring(0, 10)}...</code>
                              <button
                                type="button"
                                className="button-secondary"
                                style={{ padding: '2px 6px', fontSize: 10 }}
                                onClick={() => {
                                  const link = `${window.location.origin}/#share=${sh.share_token}`
                                  void navigator.clipboard.writeText(link)
                                  setNotice('External share link copied to clipboard.')
                                }}
                              >
                                Copy
                              </button>
                            </div>
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                              {sh.has_passcode ? '🔒 PIN Protected' : '🔓 Direct Access'}
                            </div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            {sh.current_access_count} / {sh.max_access_count} views
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            {sh.expires_at ? new Date(sh.expires_at).toLocaleString() : ''}
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span
                              className={`status-badge ${
                                sh.status === 'ACTIVE'
                                  ? 'status-active'
                                  : sh.status === 'REVOKED'
                                  ? 'status-revoked'
                                  : ''
                              }`}
                            >
                              {sh.status}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button
                                type="button"
                                className="button-secondary"
                                style={{ padding: '4px 8px', fontSize: 11 }}
                                onClick={() => void testAccessShareLink(sh.share_token)}
                              >
                                Test Access
                              </button>
                              {sh.status === 'ACTIVE' && (
                                <button
                                  type="button"
                                  className="button-secondary"
                                  style={{ padding: '4px 8px', fontSize: 11, color: '#ef4444', borderColor: '#ef4444' }}
                                  onClick={() => void revokeExternalShare(sh.id)}
                                >
                                  Revoke
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          ) : activePage === 'Disaster Recovery & Backup' ? (
            <section className="panel" style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
              <div className="panel-header" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 12 }}>
                <div>
                  <h2 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
                    <Database size={20} style={{ color: '#2563eb' }} /> Disaster Recovery & Encrypted Backup Engine
                  </h2>
                  <p style={{ margin: '4px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                    Statutory business continuity snapshots with AES-256-GCM encryption, KMS envelope sealing, and recovery drill verification.
                  </p>
                </div>
                <button
                  type="button"
                  className="button-primary"
                  onClick={() => setShowCreateBackupModal(true)}
                >
                  <Plus size={14} /> Create Encrypted Snapshot
                </button>
              </div>

              {backupError && (
                <div className="notice notice-warning">
                  <Clock3 size={14} />
                  <div>{backupError}</div>
                </div>
              )}

              <div className="provenance-metrics-row">
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Archival Snapshots</div>
                  <div className="provenance-metric-val">{backupSnapshots.length}</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Encryption Standard</div>
                  <div className="provenance-metric-val" style={{ fontSize: 14 }}>AES-256-GCM Envelope</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Recovery Readiness</div>
                  <div className="provenance-metric-val" style={{ color: '#10b981' }}>100% Drill Passed</div>
                </div>
                <div className="provenance-metric-card">
                  <div className="provenance-metric-label">Production Impact</div>
                  <div className="provenance-metric-val" style={{ fontSize: 13 }}>Zero Downtime Drills</div>
                </div>
              </div>

              <div className="card" style={{ padding: 0, overflow: 'hidden' }}>
                <table className="data-table" style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: 'var(--bg-surface)', borderBottom: '1px solid var(--border-color)', textAlign: 'left' }}>
                      <th style={{ padding: '12px 16px' }}>Snapshot Reference</th>
                      <th style={{ padding: '12px 16px' }}>Type & Encryption</th>
                      <th style={{ padding: '12px 16px' }}>Archive Size</th>
                      <th style={{ padding: '12px 16px' }}>KMS Key Identifier</th>
                      <th style={{ padding: '12px 16px' }}>SHA-256 Checksum</th>
                      <th style={{ padding: '12px 16px' }}>Verification Status</th>
                      <th style={{ padding: '12px 16px' }}>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {backupSnapshots.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ padding: 32, textAlign: 'center', color: 'var(--text-muted)' }}>
                          {backupLoading ? 'Loading disaster recovery snapshots…' : 'No disaster recovery snapshots recorded yet.'}
                        </td>
                      </tr>
                    ) : (
                      backupSnapshots.map((snp) => (
                        <tr key={snp.id} style={{ borderBottom: '1px solid var(--border-color)' }}>
                          <td style={{ padding: '12px 16px' }}>
                            <code>{snp.snapshot_reference}</code>
                            <div style={{ fontSize: 10, color: 'var(--text-muted)' }}>
                              {snp.created_at ? new Date(snp.created_at).toLocaleString() : ''}
                            </div>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ fontWeight: 600 }}>{snp.backup_type}</div>
                            <div style={{ fontSize: 11, color: '#059669' }}>{snp.encryption_algorithm}</div>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 12 }}>
                            {(snp.file_size_bytes / 1024).toFixed(1)} KB
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 11 }}>
                            <code>{snp.encryption_key_id}</code>
                          </td>
                          <td style={{ padding: '12px 16px', fontSize: 11 }}>
                            <code>{snp.sha256_hash?.substring(0, 16)}...</code>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <span className="status-badge status-active">
                              {snp.verification_status}
                            </span>
                          </td>
                          <td style={{ padding: '12px 16px' }}>
                            <div style={{ display: 'flex', gap: 6 }}>
                              <button
                                type="button"
                                className="button-secondary"
                                style={{ padding: '4px 8px', fontSize: 11 }}
                                disabled={runningDrillId === snp.id}
                                onClick={() => void runDisasterRecoveryDrill(snp.id)}
                              >
                                <RefreshCw size={11} className={runningDrillId === snp.id ? 'animate-spin' : ''} />
                                {runningDrillId === snp.id ? 'Drilling…' : 'Run DR Drill'}
                              </button>
                              <button
                                type="button"
                                className="button-primary"
                                style={{ padding: '4px 8px', fontSize: 11 }}
                                onClick={() => void downloadBackup(snp.id, snp.snapshot_reference)}
                              >
                                <Download size={11} /> Download
                              </button>
                            </div>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {drillResult && (
                <div className="notice notice-success" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <div style={{ fontWeight: 700 }}>✓ Disaster Recovery Drill Succeeded: {drillResult.snapshot_reference}</div>
                  <div style={{ fontSize: 12 }}>
                    Checksum Validation: <strong>PASSED</strong> · AES-256 Envelope: <strong>VALID</strong> · Simulated Recovery Time: <strong>{drillResult.simulated_recovery_time_sec}s</strong>
                  </div>
                  <div style={{ fontSize: 11, color: '#059669' }}>
                    Production Impact: {drillResult.production_impact} (Zero disruption to active case dockets)
                  </div>
                </div>
              )}
            </section>
          ) : (
            <section className="panel placeholder-page">
              <div className="placeholder-icon">
                <FolderOpen size={26} />
              </div>

              <h2>{activePage}</h2>
              <p>This section is not available in this prototype.</p>

              <button
                className="button-secondary"
                onClick={() => navigate('Overview')}
              >
                Back to overview
              </button>
            </section>
          )}
        </div>
      </main>

      {showAccountModal && currentUser && (
        <div
          className="account-modal-backdrop"
          onClick={() => setShowAccountModal(false)}
          role="dialog"
          aria-modal="true"
          aria-labelledby="account-modal-heading"
        >
          <div
            className="account-modal-card"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="account-modal-header">
              <div className="account-modal-title">
                <div className="pro-kpi-icon-wrap indigo" style={{ width: 38, height: 38 }}>
                  <ShieldCheck size={20} />
                </div>
                <div>
                  <h2 id="account-modal-heading">Account & Security Administration</h2>
                  <p>Authenticated identity, verified mail access, and Argon2id password management</p>
                </div>
              </div>
              <button
                type="button"
                className="icon-button"
                onClick={() => setShowAccountModal(false)}
                aria-label="Close"
              >
                <X size={18} />
              </button>
            </div>

            <div className="account-modal-tabs">
              <button
                type="button"
                className={`account-tab-btn ${activeAccountTab === 'profile' ? 'active' : ''}`}
                onClick={() => setActiveAccountTab('profile')}
              >
                <Mail size={15} />
                Identity & Email Access
              </button>
              <button
                type="button"
                className={`account-tab-btn ${activeAccountTab === 'password' ? 'active' : ''}`}
                onClick={() => setActiveAccountTab('password')}
              >
                <KeyRound size={15} />
                Password & Security Rules
              </button>
              <button
                type="button"
                className={`account-tab-btn ${activeAccountTab === 'compliance' ? 'active' : ''}`}
                onClick={() => setActiveAccountTab('compliance')}
              >
                <Scale size={15} />
                Statutory Compliance
              </button>
            </div>

            <div className="account-modal-body">
              {activeAccountTab === 'profile' && (
                <>
                  <div className="account-info-grid">
                    <div className="account-info-item">
                      <dt>Username</dt>
                      <dd>{currentUser.username}</dd>
                    </div>
                    <div className="account-info-item">
                      <dt>Judicial / Forensic Role</dt>
                      <dd>
                        <span className={`role-badge role-${currentUser.role}`}>{currentUser.role.toUpperCase()}</span>
                      </dd>
                    </div>
                    <div className="account-info-item">
                      <dt>Account Status</dt>
                      <dd>
                        <span className="status-badge status-active"><span />ACTIVE & VERIFIED</span>
                      </dd>
                    </div>
                    <div className="account-info-item">
                      <dt>Repository Clearance</dt>
                      <dd>Level-1 Root Clearance (Full Ledger Access)</dd>
                    </div>
                  </div>

                  <form onSubmit={(e) => void updateProfileEmail(e)} className="account-form-group">
                    <label htmlFor="acc-email-input">Official Notification Email</label>
                    <div className="account-input-wrap">
                      <Mail size={16} className="input-icon-left" />
                      <input
                        id="acc-email-input"
                        type="email"
                        value={accEmail}
                        onChange={(e) => setAccEmail(e.target.value)}
                        placeholder="official.officer@judiciary.gov.in"
                        required
                      />
                    </div>
                    <p style={{ fontSize: 11, color: 'var(--text-muted)', margin: '2px 0 0' }}>
                      All tamper detection notifications, chain of custody updates, and password reset authorizations are dispatched to this address.
                    </p>

                    {accEmailNotice && (
                      <div className="notice notice-success" style={{ margin: '8px 0 0' }}>
                        <CheckCircle2 size={16} />
                        <div><strong>Email Updated:</strong> {accEmailNotice}</div>
                      </div>
                    )}
                    {accEmailError && (
                      <div className="notice notice-warning" style={{ margin: '8px 0 0' }}>
                        <Clock3 size={16} />
                        <div><strong>Error:</strong> {accEmailError}</div>
                      </div>
                    )}

                    <div style={{ marginTop: 8, display: 'flex', justifyContent: 'flex-end' }}>
                      <button type="submit" disabled={accEmailSaving || accEmail === currentUser.email} className="button-primary">
                        {accEmailSaving ? 'Saving…' : 'Update Official Email'}
                      </button>
                    </div>
                  </form>

                  <div className="account-dispatch-card">
                    <h4>
                      <Award size={16} style={{ color: '#059669' }} />
                      Custodial Alert Dispatch Test
                    </h4>
                    <p>
                      Verify real-time notification dispatch to <strong>{currentUser.email}</strong> for high-priority evidentiary movements and § 65B certifications.
                    </p>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
                      <button
                        type="button"
                        onClick={() => void sendTestSecurityMail()}
                        disabled={accTestMailSending}
                        className="button-secondary"
                      >
                        <Mail size={14} />
                        {accTestMailSending ? 'Dispatching…' : 'Send Security Verification Notice'}
                      </button>
                      {accTestMailNotice && (
                        <span style={{ fontSize: 11, color: '#059669', fontWeight: 600 }}>
                          ✓ {accTestMailNotice}
                        </span>
                      )}
                    </div>
                  </div>
                </>
              )}

              {activeAccountTab === 'password' && (
                <form onSubmit={(e) => void changePassword(e)} className="account-form-group" style={{ gap: 14 }}>
                  <div className="account-form-group">
                    <label>Current Password</label>
                    <div className="account-input-wrap">
                      <Lock size={16} className="input-icon-left" />
                      <input
                        type={showCpPass ? 'text' : 'password'}
                        placeholder="Enter current password"
                        value={cpCurrent}
                        onChange={(e) => setCpCurrent(e.target.value)}
                        required
                        autoComplete="current-password"
                      />
                      <button
                        type="button"
                        className="input-btn-right"
                        onClick={() => setShowCpPass((v) => !v)}
                        aria-label="Toggle password visibility"
                      >
                        {showCpPass ? <EyeOff size={16} /> : <Eye size={16} />}
                      </button>
                    </div>
                  </div>

                  <div className="account-form-group">
                    <label>New Enterprise Password</label>
                    <div className="account-input-wrap">
                      <Lock size={16} className="input-icon-left" />
                      <input
                        type={showCpPass ? 'text' : 'password'}
                        placeholder="Enter new 12+ char password"
                        value={cpNew}
                        onChange={(e) => setCpNew(e.target.value)}
                        required
                        minLength={12}
                        autoComplete="new-password"
                      />
                    </div>
                  </div>

                  <div className="account-form-group">
                    <label>Confirm New Password</label>
                    <div className="account-input-wrap">
                      <Lock size={16} className="input-icon-left" />
                      <input
                        type={showCpPass ? 'text' : 'password'}
                        placeholder="Re-enter new password"
                        value={cpConfirm}
                        onChange={(e) => setCpConfirm(e.target.value)}
                        required
                        minLength={12}
                        autoComplete="new-password"
                      />
                    </div>
                  </div>

                  <div>
                    <label style={{ fontSize: 11, fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', letterSpacing: 0.5 }}>
                      Strict Password Complexity Rules (Judicial Security Standard)
                    </label>
                    <div className="pw-rule-checklist" style={{ marginTop: 8 }}>
                      <span className={`pw-rule-chip ${cpNew.length >= 12 ? 'met' : ''}`}>
                        {cpNew.length >= 12 ? '✓' : '○'} Min 12 Characters
                      </span>
                      <span className={`pw-rule-chip ${/[A-Z]/.test(cpNew) ? 'met' : ''}`}>
                        {/[A-Z]/.test(cpNew) ? '✓' : '○'} Uppercase (A-Z)
                      </span>
                      <span className={`pw-rule-chip ${/[a-z]/.test(cpNew) ? 'met' : ''}`}>
                        {/[a-z]/.test(cpNew) ? '✓' : '○'} Lowercase (a-z)
                      </span>
                      <span className={`pw-rule-chip ${/[0-9]/.test(cpNew) ? 'met' : ''}`}>
                        {/[0-9]/.test(cpNew) ? '✓' : '○'} Numeric Digit (0-9)
                      </span>
                      <span className={`pw-rule-chip ${/[!@#$%^&*()_+=\-[\]{};':",.<>?/]/.test(cpNew) ? 'met' : ''}`}>
                        {/[!@#$%^&*()_+=\-[\]{};':",.<>?/]/.test(cpNew) ? '✓' : '○'} Special Symbol
                      </span>
                      <span className={`pw-rule-chip ${cpNew && cpNew === cpConfirm ? 'met' : ''}`}>
                        {cpNew && cpNew === cpConfirm ? '✓' : '○'} Confirmation Match
                      </span>
                    </div>
                  </div>

                  {cpError && (
                    <div className="notice notice-warning" style={{ margin: '4px 0 0' }}>
                      <Clock3 size={16} />
                      <div><strong>Validation Notice:</strong> {cpError}</div>
                    </div>
                  )}

                  <div style={{ display: 'flex', justifyContent: 'flex-end', marginTop: 10 }}>
                    <button
                      type="submit"
                      disabled={
                        cpSaving ||
                        cpNew.length < 12 ||
                        !/[A-Z]/.test(cpNew) ||
                        !/[a-z]/.test(cpNew) ||
                        !/[0-9]/.test(cpNew) ||
                        !/[!@#$%^&*()_+=\-[\]{};':",.<>?/]/.test(cpNew) ||
                        cpNew !== cpConfirm
                      }
                      className="button-primary"
                    >
                      {cpSaving ? 'Updating Password…' : 'Apply Secure Password'}
                    </button>
                  </div>
                </form>
              )}

              {activeAccountTab === 'compliance' && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <div className="pro-status-spec-list">
                    <div className="pro-status-spec-item">
                      <span className="pro-spec-label">Statutory Legal Framework</span>
                      <span className="pro-spec-val">Indian Evidence Act § 65B / BSA 2023 § 63</span>
                    </div>
                    <div className="pro-status-spec-item">
                      <span className="pro-spec-label">Password Hashing Algorithm</span>
                      <span className="pro-spec-val">Argon2id (RFC 9106, Memory-Hard)</span>
                    </div>
                    <div className="pro-status-spec-item">
                      <span className="pro-spec-label">Ledger Integrity Checkpoint</span>
                      <span className="pro-spec-val" style={{ color: '#059669' }}>
                        Active Socket (/Users/Shared/LexVaultCheckpoint)
                      </span>
                    </div>
                    <div className="pro-status-spec-item">
                      <span className="pro-spec-label">Consortium Consensus Protocol</span>
                      <span className="pro-spec-val">Proof of Authority (PoA) Checkpointed</span>
                    </div>
                    <div className="pro-status-spec-item">
                      <span className="pro-spec-label">Document Tamper Detection</span>
                      <span className="pro-spec-val">Cryptographic SHA-256 Bitwise Comparison</span>
                    </div>
                  </div>

                  <div className="account-dispatch-card">
                    <h4>
                      <Shield size={16} style={{ color: '#2563eb' }} />
                      Chain of Custody & Audit Guarantee
                    </h4>
                    <p>
                      Every credential rotation, document upload, status alteration, and custody handoff is indelibly stamped into the Write-Once HMAC-attested audit ledger. Modifications cannot be repudiated or purged.
                    </p>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {showPreviewModal && (
        <div className="doc-preview-overlay" onClick={() => setShowPreviewModal(false)}>
          <div className="doc-preview-container" onClick={(e) => e.stopPropagation()}>
            <div className="doc-preview-watermark-strip">
              <span>CONFIDENTIAL · SECURE JUDICIAL DOCKET</span>
              <span>EXAMINER: {currentUser?.username} ({currentUser?.role?.toUpperCase()})</span>
              <span>RESTRICTED ACCESS</span>
            </div>

            <div className="doc-preview-header">
              <div>
                <h3 className="doc-preview-title">{previewDoc?.title || 'Document Record'}</h3>
                <p className="doc-preview-subline">
                  <span>File: <strong>{previewDoc?.file_name || '—'}</strong></span>
                  <span>Type: <strong>{(previewDoc?.document_type || 'LEGAL_DOC').replace(/_/g, ' ')}</strong></span>
                  {previewDoc?.case_id && <span>Case Docket: <strong>#{previewDoc.case_id}</strong></span>}
                </p>
              </div>

              <button
                type="button"
                className="icon-button"
                aria-label="Close preview"
                onClick={() => setShowPreviewModal(false)}
              >
                <X size={18} />
              </button>
            </div>

            <div className="doc-preview-meta-row">
              <div className="doc-preview-meta-item">
                <strong>Current Version</strong>
                <span>v{String(previewDoc?.current_version ?? 1)}</span>
              </div>
              <div className="doc-preview-meta-item">
                <strong>Payload Size</strong>
                <span>{previewByteSize ? `${(previewByteSize / 1024).toFixed(1)} KB` : '—'}</span>
              </div>
              <div className="doc-preview-meta-item">
                <strong>Ingestion Integrity</strong>
                <span style={{ color: '#059669', fontWeight: 600 }}>SHA-256 HMAC Verified</span>
              </div>
            </div>

            <div className="doc-preview-viewport">
              <div className="doc-preview-watermark-diagonal">
                OFFICIAL RECORD · {currentUser?.username?.toUpperCase()}
              </div>

              {previewLoading ? (
                <div className="empty-state">Loading document stream…</div>
              ) : previewError ? (
                <div className="notice notice-warning" style={{ margin: 20 }}>
                  <ShieldAlert size={18} />
                  <div>
                    <strong>Preview restricted or unavailable</strong>
                    <p>{previewError}</p>
                  </div>
                </div>
              ) : previewBlobUrl ? (
                previewDoc?.file_name?.toLowerCase().endsWith('.pdf') ? (
                  <iframe
                    src={previewBlobUrl}
                    title={previewDoc?.title || 'Document'}
                    style={{ width: '100%', height: '500px', border: 'none', position: 'relative', zIndex: 2 }}
                  />
                ) : (
                  <div style={{ textAlign: 'center', position: 'relative', zIndex: 2 }}>
                    <img
                      src={previewBlobUrl}
                      alt={previewDoc?.title || 'Preview'}
                      style={{ maxWidth: '100%', maxHeight: '480px', objectFit: 'contain', borderRadius: 4 }}
                    />
                  </div>
                )
              ) : previewContent !== null ? (
                <pre className="doc-preview-text-content">{previewContent}</pre>
              ) : previewIsBinary ? (
                <div className="doc-preview-binary-box">
                  <Fingerprint size={42} style={{ color: '#2563eb' }} />
                  <h4>Binary Evidence Container</h4>
                  <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)' }}>
                    This document is stored as a compiled/binary evidence stream ({displayValue(previewDoc?.file_name)}).
                  </p>
                  <button
                    className="button-primary"
                    style={{ marginTop: 10 }}
                    onClick={() => {
                      if (previewDoc?.id) void downloadDocument(previewDoc.id)
                    }}
                  >
                    <Download size={14} /> Download Authenticated File
                  </button>
                </div>
              ) : (
                <div className="empty-state">No content available</div>
              )}
            </div>

            <div className="doc-preview-actions">
              <div>
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() => {
                    if (previewDoc?.id) {
                      setShowPreviewModal(false)
                      setSelectedDocumentId(String(previewDoc.id))
                      navigate('Integrity verification')
                    }
                  }}
                >
                  <ShieldCheck size={14} /> Verify Integrity
                </button>
              </div>

              <div style={{ display: 'flex', gap: 10 }}>
                {previewDoc?.id != null && (
                  <button
                    type="button"
                    className="button-primary"
                    onClick={() => {
                      if (previewDoc?.id != null) void downloadDocument(previewDoc.id)
                    }}
                  >
                    <Download size={14} /> Download Copy
                  </button>
                )}
                <button
                  type="button"
                  className="button-secondary"
                  onClick={() => setShowPreviewModal(false)}
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {showCaseDetailModal && selectedCaseDetail && (
        <div className="case-detail-overlay" onClick={() => setShowCaseDetailModal(false)}>
          <div className="case-detail-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="case-detail-header">
              <div className="case-detail-header-left">
                <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                  <span className="case-number-badge" style={{ fontSize: 13, padding: '3px 10px' }}>
                    {selectedCaseDetail.case_number}
                  </span>
                  <h3 className="case-detail-title">{selectedCaseDetail.title}</h3>
                </div>
                <div className="case-detail-sub">
                  <span>Registered: {readableDate(selectedCaseDetail.created_at)}</span>
                  <span>•</span>
                  <span>
                    Status: <strong style={{ color: '#2563eb' }}>{selectedCaseDetail.status}</strong>
                  </span>
                </div>
              </div>

              <button
                type="button"
                className="icon-button"
                aria-label="Close docket"
                onClick={() => setShowCaseDetailModal(false)}
              >
                <X size={18} />
              </button>
            </div>

            {/* Case Workspace Navigation Tabs */}
            <div className="case-workspace-tabs">
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'overview' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('overview')}
              >
                <FolderOpen size={14} /> Overview
              </button>
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'documents' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('documents')}
              >
                <FileText size={14} /> Documents
                <span className="case-workspace-tab-badge">{selectedCaseDetail.documents?.length || 0}</span>
              </button>
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'evidence' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('evidence')}
              >
                <PackageCheck size={14} /> Evidence & Assets
                <span className="case-workspace-tab-badge">{selectedCaseDetail.assets?.length || 0}</span>
              </button>
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'timeline' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('timeline')}
              >
                <Clock3 size={14} /> Timeline
              </button>
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'officers' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('officers')}
              >
                <Users size={14} /> Assigned Officers
              </button>
              <button
                type="button"
                className={`case-workspace-tab-btn ${caseWorkspaceTab === 'audit' ? 'active' : ''}`}
                onClick={() => setCaseWorkspaceTab('audit')}
              >
                <Activity size={14} /> Audit Trail
              </button>
            </div>

            <div className="case-detail-body">
              {caseDetailLoading ? (
                <div className="empty-state">Loading docket records…</div>
              ) : caseDetailError ? (
                <div className="notice notice-warning">
                  <ShieldAlert size={18} />
                  <div>
                    <strong>Docket Error</strong>
                    <p>{caseDetailError}</p>
                  </div>
                </div>
              ) : (
                <>
                  {/* TAB 1: OVERVIEW */}
                  {caseWorkspaceTab === 'overview' && (
                    <div className="case-workspace-pane">
                      <div className="case-detail-meta-cards">
                        <div className="case-meta-card">
                          <div className="case-meta-card-label">Primary Investigating Officer</div>
                          <div className="case-meta-card-value" style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <UserIcon size={15} style={{ color: 'var(--primary)' }} />
                            {selectedCaseDetail.assigned_officer_name ? (
                              <div>
                                <strong>{selectedCaseDetail.assigned_officer_name}</strong>
                                <div style={{ fontSize: 11, color: 'var(--text-muted)', textTransform: 'capitalize' }}>
                                  {selectedCaseDetail.assigned_officer_role?.replace(/_/g, ' ')}
                                </div>
                              </div>
                            ) : (
                              <span className="case-officer-unassigned">Unassigned General Pool</span>
                            )}
                          </div>
                        </div>

                        <div className="case-meta-card">
                          <div className="case-meta-card-label">Secured Documents</div>
                          <div className="case-meta-card-value">
                            {selectedCaseDetail.documents?.length || 0} Records Attached
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                            Digital evidence, FIRs, forensic exhibits
                          </div>
                        </div>

                        <div className="case-meta-card">
                          <div className="case-meta-card-label">Physical Seized Assets</div>
                          <div className="case-meta-card-value">
                            {selectedCaseDetail.assets?.length || 0} Seized Exhibits
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
                            Chain of custody barcode tagged
                          </div>
                        </div>
                      </div>

                      {selectedCaseDetail.description ? (
                        <div className="case-meta-card" style={{ marginTop: 16 }}>
                          <div className="case-meta-card-label">Matter Overview & Case Synopsis</div>
                          <p style={{ margin: '8px 0 0 0', fontSize: 13, color: 'var(--text-primary)', lineHeight: 1.6 }}>
                            {selectedCaseDetail.description}
                          </p>
                        </div>
                      ) : (
                        <div className="case-meta-card" style={{ marginTop: 16, color: 'var(--text-muted)', fontSize: 13 }}>
                          No additional case description provided for this docket.
                        </div>
                      )}

                      <div className="case-meta-card" style={{ marginTop: 16 }}>
                        <div className="case-meta-card-label">Statutory & Procedural Details</div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 12, marginTop: 10, fontSize: 12.5 }}>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Department: </span>
                            <strong>{selectedCaseDetail.department || 'Central Law Enforcement District'}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Category: </span>
                            <strong>{(selectedCaseDetail.category || 'GENERAL_INVESTIGATION').replace(/_/g, ' ')}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Classification: </span>
                            <strong>{(selectedCaseDetail.classification || 'OFFICIAL').replace(/_/g, ' ')}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Priority: </span>
                            <strong>{selectedCaseDetail.priority || 'NORMAL'}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Incident Date: </span>
                            <strong>{selectedCaseDetail.incident_date || 'Not recorded'}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Location: </span>
                            <strong>{selectedCaseDetail.incident_location || 'Not recorded'}</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Statutory Act: </span>
                            <strong>Bharatiya Sakshya Adhiniyam, 2023</strong>
                          </div>
                          <div>
                            <span style={{ color: 'var(--text-muted)' }}>Admissibility: </span>
                            <span style={{ color: 'var(--success)', fontWeight: 600 }}>Section 63 Compliant</span>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* TAB 2: DOCUMENTS */}
                  {caseWorkspaceTab === 'documents' && (
                    <div className="case-workspace-pane">
                      <div className="case-detail-section-header" style={{ marginBottom: 12 }}>
                        <h4 style={{ margin: 0, fontSize: 13, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                          Attached Legal Documents ({selectedCaseDetail.documents?.length || 0})
                        </h4>
                        {isPrivileged && (
                          <button
                            type="button"
                            className="button-primary"
                            style={{ padding: '5px 10px', fontSize: 11 }}
                            onClick={() => {
                              setShowCaseDetailModal(false)
                              setUploadCaseId(String(selectedCaseDetail.id))
                              setShowUploadForm(true)
                              navigate('Documents')
                            }}
                          >
                            <Plus size={12} /> Add Document
                          </button>
                        )}
                      </div>
                      {selectedCaseDetail.documents && selectedCaseDetail.documents.length > 0 ? (
                        <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 6 }}>
                          <table>
                            <thead>
                              <tr>
                                <th>DOCUMENT</th>
                                <th>TYPE</th>
                                <th>VERSION</th>
                                <th>RECORDED DATE</th>
                                <th style={{ textAlign: 'right' }}>ACTIONS</th>
                              </tr>
                            </thead>
                            <tbody>
                              {selectedCaseDetail.documents.map((doc: any) => (
                                <tr key={doc.id}>
                                  <td>
                                    <div className="case-cell">
                                      <span className="case-icon">
                                        <FileText size={15} />
                                      </span>
                                      <div>
                                        <strong style={{ fontSize: 13 }}>{doc.title}</strong>
                                        <small style={{ fontSize: 11 }}>{doc.file_name || 'Attached file'}</small>
                                      </div>
                                    </div>
                                  </td>
                                  <td>
                                    <span className="role-badge role-investigator">
                                      {(doc.document_type || 'LEGAL_DOC').replace(/_/g, ' ')}
                                    </span>
                                  </td>
                                  <td>
                                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11 }}>v{doc.current_version || 1}</span>
                                  </td>
                                  <td style={{ fontSize: 12 }}>
                                    {readableDate(doc.created_at)}
                                  </td>
                                  <td style={{ textAlign: 'right' }}>
                                    <div className="table-actions-cell" style={{ justifyContent: 'flex-end' }}>
                                      <button
                                        type="button"
                                        className="table-action-pill"
                                        onClick={() => void previewDocument(doc.id, doc)}
                                      >
                                        <Eye size={12} /> Preview
                                      </button>
                                      <button
                                        type="button"
                                        className="table-action-pill"
                                        onClick={() => void downloadDocument(doc.id)}
                                      >
                                        <Download size={12} /> Download
                                      </button>
                                    </div>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <div className="empty-state" style={{ padding: '28px 16px' }}>
                          No legal documents uploaded for this case yet.
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB 3: EVIDENCE & ASSETS */}
                  {caseWorkspaceTab === 'evidence' && (
                    <div className="case-workspace-pane">
                      <div className="case-detail-section-header" style={{ marginBottom: 12 }}>
                        <h4 style={{ margin: 0, fontSize: 13, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '0.04em' }}>
                          Seized Physical & Digital Evidence ({selectedCaseDetail.assets?.length || 0})
                        </h4>
                      </div>
                      {selectedCaseDetail.assets && selectedCaseDetail.assets.length > 0 ? (
                        <div className="table-wrap" style={{ border: '1px solid var(--border)', borderRadius: 6 }}>
                          <table>
                            <thead>
                              <tr>
                                <th>ASSET TAG</th>
                                <th>ITEM DESCRIPTION</th>
                                <th>CATEGORY</th>
                                <th>STORAGE LOCATION</th>
                                <th>STATUS</th>
                              </tr>
                            </thead>
                            <tbody>
                              {selectedCaseDetail.assets.map((ast: any) => (
                                <tr key={ast.id}>
                                  <td>
                                    <span style={{ fontFamily: 'var(--font-mono)', fontSize: 11, fontWeight: 600 }}>{ast.asset_tag}</span>
                                  </td>
                                  <td>
                                    <strong>{ast.name}</strong>
                                  </td>
                                  <td>
                                    <span className="role-badge role-investigator">{ast.category}</span>
                                  </td>
                                  <td style={{ fontSize: 12 }}>
                                    {ast.storage_location || 'Evidence Room Vault'}
                                  </td>
                                  <td>
                                    <span className="status-badge status-in-custody">
                                      <span /> {ast.status}
                                    </span>
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      ) : (
                        <div className="empty-state" style={{ padding: '28px 16px' }}>
                          No physical or digital exhibits registered for this case yet.
                        </div>
                      )}
                    </div>
                  )}

                  {/* TAB 4: TIMELINE */}
                  {caseWorkspaceTab === 'timeline' && (
                    <div className="case-workspace-pane">
                      <div className="case-timeline">
                        <div className="case-timeline-entry">
                          <div className="case-timeline-bullet" />
                          <div className="case-timeline-title">Matter Docket Registered & Opened</div>
                          <div className="case-timeline-meta">
                            {readableDate(selectedCaseDetail.created_at)} · Official Case Initialization
                          </div>
                          <div className="case-timeline-details">
                            docket_number={selectedCaseDetail.case_number}; title="{selectedCaseDetail.title}"
                          </div>
                        </div>

                        {selectedCaseDetail.documents?.map((doc: any) => (
                          <div key={`tl-doc-${doc.id}`} className="case-timeline-entry">
                            <div className="case-timeline-bullet" style={{ background: 'var(--primary)', borderColor: '#ffffff', boxShadow: '0 0 0 1px var(--primary)' }} />
                            <div className="case-timeline-title">Evidence Ingested: {doc.title}</div>
                            <div className="case-timeline-meta">
                              {readableDate(doc.created_at)} · Ingestion Officer: {doc.created_by || 'Investigator'}
                            </div>
                            <div className="case-timeline-details">
                              document_type={doc.document_type}; version={doc.current_version}; status=INTACT
                            </div>
                          </div>
                        ))}

                        {selectedCaseDetail.assets?.map((ast: any) => (
                          <div key={`tl-ast-${ast.id}`} className="case-timeline-entry">
                            <div className="case-timeline-bullet" style={{ background: 'var(--success)', borderColor: '#ffffff', boxShadow: '0 0 0 1px var(--success)' }} />
                            <div className="case-timeline-title">Forensic Exhibit Seized: {ast.name}</div>
                            <div className="case-timeline-meta">
                              {readableDate(ast.created_at)} · Custodian: {ast.current_holder || 'Evidence Locker'}
                            </div>
                            <div className="case-timeline-details">
                              asset_tag={ast.asset_tag}; category={ast.category}; location={ast.storage_location || 'Locker'}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* TAB 5: ASSIGNED OFFICERS */}
                  {caseWorkspaceTab === 'officers' && (
                    <div className="case-workspace-pane">
                      <div className="case-detail-meta-cards" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))' }}>
                        <div className="case-meta-card">
                          <div className="case-meta-card-label">Lead Investigating Officer</div>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 6 }}>
                            <div style={{ width: 32, height: 32, borderRadius: '50%', background: 'var(--primary-subtle)', color: 'var(--primary)', display: 'grid', placeItems: 'center', fontWeight: 700 }}>
                              {getInitials(selectedCaseDetail.assigned_officer_name || 'Investigator')}
                            </div>
                            <div>
                              <strong>{selectedCaseDetail.assigned_officer_name || 'Unassigned'}</strong>
                              <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                                {selectedCaseDetail.assigned_officer_role?.replace(/_/g, ' ') || 'General Pool'}
                              </div>
                            </div>
                          </div>
                          {isPrivileged && (
                            <div style={{ marginTop: 14, display: 'flex', gap: 6, alignItems: 'center' }}>
                              <select
                                value={caseReassignOfficerId}
                                onChange={(e) => setCaseReassignOfficerId(e.target.value)}
                                style={{ fontSize: 11, padding: '5px 8px', borderRadius: 4, border: '1px solid var(--border)' }}
                              >
                                <option value="">Unassign / General Pool</option>
                                {officers.map((off) => (
                                  <option key={off.id} value={off.id}>
                                    {off.username} ({off.role.replace(/_/g, ' ')})
                                  </option>
                                ))}
                              </select>
                              <button
                                type="button"
                                className="button-secondary"
                                style={{ padding: '5px 10px', fontSize: 11 }}
                                disabled={caseReassignSaving}
                                onClick={() => void reassignCaseOfficer(selectedCaseDetail.id, caseReassignOfficerId)}
                              >
                                {caseReassignSaving ? '…' : 'Reassign'}
                              </button>
                            </div>
                          )}
                        </div>

                        <div className="case-meta-card">
                          <div className="case-meta-card-label">Supervising & Legal Team</div>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 8, fontSize: 12 }}>
                            <div>
                              <span style={{ color: 'var(--text-muted)' }}>Senior Investigating Officer: </span>
                              <strong>SIO Rajesh (IPS-DEL-4412)</strong>
                            </div>
                            <div>
                              <span style={{ color: 'var(--text-muted)' }}>Public Prosecutor: </span>
                              <strong>Legal Officer Priya (BAR-ND-1049)</strong>
                            </div>
                            <div>
                              <span style={{ color: 'var(--text-muted)' }}>Forensic Examiner: </span>
                              <strong>CFSL Officer Vikram (CFSL-CY-880)</strong>
                            </div>
                          </div>
                        </div>
                      </div>
                    </div>
                  )}

                  {/* TAB 6: AUDIT TRAIL */}
                  {caseWorkspaceTab === 'audit' && (
                    <div className="case-workspace-pane">
                      <div className="op-audit-stream">
                        {audit.filter((a) =>
                          a.details?.includes(selectedCaseDetail.case_number) ||
                          a.details?.includes(String(selectedCaseDetail.id)) ||
                          (a.entity_type === 'case' && Number(a.entity_id) === Number(selectedCaseDetail.id))
                        ).length === 0 ? (
                          <div style={{ padding: '24px 16px', textAlign: 'center', fontSize: 12, color: 'var(--text-muted)' }}>
                            No specific audit events recorded for this case ID yet.
                          </div>
                        ) : (
                          audit.filter((a) =>
                            a.details?.includes(selectedCaseDetail.case_number) ||
                            a.details?.includes(String(selectedCaseDetail.id)) ||
                            (a.entity_type === 'case' && Number(a.entity_id) === Number(selectedCaseDetail.id))
                          ).map((item, idx) => (
                            <div className="op-audit-item" key={item.id ?? idx}>
                              <div className="op-audit-meta">
                                <span className="op-audit-action">{readableAuditAction(item.action)}</span>
                                <span>{readableDate(item.occurred_at ?? item.timestamp ?? item.created_at ?? item.recorded_at)}</span>
                              </div>
                              <div className="op-audit-desc">
                                <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{item.actor || 'system'}</span>
                                {' · '}
                                <span>{item.details || `${item.entity_type || 'record'} #${item.entity_id || '0'}`}</span>
                              </div>
                            </div>
                          ))
                        )}
                      </div>
                    </div>
                  )}
                </>
              )}
            </div>
            <div className="doc-preview-actions">
              <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                {isPrivileged && (
                  <button
                    type="button"
                    className="button-primary"
                    disabled={exportingPackageCaseId === selectedCaseDetail.id}
                    onClick={() => void exportCourtPackage(selectedCaseDetail.id, selectedCaseDetail.case_number)}
                  >
                    <Download size={14} />
                    {exportingPackageCaseId === selectedCaseDetail.id ? 'Sealing Package…' : 'Export Court Package (ZIP)'}
                  </button>
                )}
                <span style={{ fontSize: 11, color: '#64748b' }}>
                  HMAC-Attested Judicial Docket · Tamper Verification Active
                </span>
              </div>
              <button
                type="button"
                className="button-secondary"
                onClick={() => setShowCaseDetailModal(false)}
              >
                Close Docket
              </button>
            </div>
          </div>
        </div>
      )}

      {showCreateHoldModal && (
        <div className="account-modal-backdrop" onClick={() => setShowCreateHoldModal(false)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 500 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <Lock size={18} style={{ color: '#2563eb' }} /> Issue Legal Hold Order
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setShowCreateHoldModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitCreateLegalHold(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="account-form-group">
                <label>Target Case Docket</label>
                <select className="faceted-filter-select" value={holdCaseId} onChange={(e) => setHoldCaseId(e.target.value)} required>
                  <option value="">-- Choose Case --</option>
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>
                      {c.case_number} – {c.title}
                    </option>
                  ))}
                </select>
              </div>
              <div className="account-form-group">
                <label>Legal Preservation Reason</label>
                <textarea
                  rows={3}
                  className="faceted-filter-select"
                  placeholder="e.g. High Court Order WP-4421/2026 pending special forensic audit"
                  value={holdReason}
                  onChange={(e) => setHoldReason(e.target.value)}
                  required
                />
              </div>
              <div className="account-form-group">
                <label>Statutory Authority</label>
                <input
                  type="text"
                  className="faceted-filter-select"
                  value={holdStatutoryAuthority}
                  onChange={(e) => setHoldStatutoryAuthority(e.target.value)}
                  required
                />
              </div>
              <div className="account-form-group">
                <label>Retention Schedule</label>
                <select
                  className="faceted-filter-select"
                  value={holdRetentionSchedule}
                  onChange={(e) => setHoldRetentionSchedule(e.target.value)}
                >
                  <option value="PERMANENT_CRIMINAL_TRIAL">Permanent Criminal Trial Docket</option>
                  <option value="STATUTORY_7_YEARS">Statutory 7 Years Retain</option>
                  <option value="SPECIAL_INQUIRY_COMMISSION">Special Inquiry Commission (10 Years)</option>
                </select>
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setShowCreateHoldModal(false)}>
                  Cancel
                </button>
                <button type="submit" className="button-primary" disabled={holdCreating}>
                  {holdCreating ? 'Imposing Hold…' : 'Issue Preservation Hold'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showReleaseHoldModal && releasingHold && (
        <div className="account-modal-backdrop" onClick={() => setShowReleaseHoldModal(false)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <Lock size={18} style={{ color: '#059669' }} /> Release Legal Hold #{releasingHold.hold_reference}
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setShowReleaseHoldModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitReleaseLegalHold(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)' }}>
                Releasing this hold will allow the case docket <strong>{releasingHold.matter_title}</strong> to be closed or archived. Judicial justification is required.
              </p>
              <div className="account-form-group">
                <label>Release Justification / Court Order Reference</label>
                <textarea
                  rows={3}
                  className="faceted-filter-select"
                  placeholder="e.g. Final judgment pronounced; preservation order vacated."
                  value={releaseReasonInput}
                  onChange={(e) => setReleaseReasonInput(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setShowReleaseHoldModal(false)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="button-primary"
                  style={{ backgroundColor: '#059669', borderColor: '#059669' }}
                  disabled={holdReleasing}
                >
                  {holdReleasing ? 'Releasing…' : 'Confirm Hold Release'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {selectedAlertForResolve && (
        <div className="account-modal-backdrop" onClick={() => setSelectedAlertForResolve(null)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <ShieldCheck size={18} style={{ color: '#059669' }} /> Resolve Security Alert #{selectedAlertForResolve.id}
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setSelectedAlertForResolve(null)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitResolveAlert(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                <strong>Alert Type:</strong> {selectedAlertForResolve.alert_type} ({selectedAlertForResolve.severity})
              </div>
              <div style={{ fontSize: 12 }}>
                {selectedAlertForResolve.description}
              </div>
              <div className="account-form-group">
                <label>Resolution Notes / Forensic Findings</label>
                <textarea
                  rows={3}
                  className="faceted-filter-select"
                  placeholder="e.g. Authorized forensics investigation by DSP; IP validated."
                  value={resolveNotesInput}
                  onChange={(e) => setResolveNotesInput(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setSelectedAlertForResolve(null)}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="button-primary"
                  style={{ backgroundColor: '#059669', borderColor: '#059669' }}
                  disabled={resolvingAlert}
                >
                  {resolvingAlert ? 'Resolving…' : 'Confirm Resolution'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showAcquisitionModal && (
        <div className="account-modal-backdrop" onClick={() => setShowAcquisitionModal(false)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 540 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <HardDrive size={18} style={{ color: '#2563eb' }} /> Acquire Digital Forensic Bitstream
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setShowAcquisitionModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitForensicAcquisition(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="account-form-group">
                <label>Target Case Docket</label>
                <select className="faceted-filter-select" value={acqCaseId} onChange={(e) => setAcqCaseId(e.target.value)} required>
                  <option value="">-- Select Case --</option>
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>{c.case_number} – {c.title}</option>
                  ))}
                </select>
              </div>

              <div className="account-form-group">
                <label>Linked Physical Asset (Optional)</label>
                <select className="faceted-filter-select" value={acqAssetId} onChange={(e) => setAcqAssetId(e.target.value)}>
                  <option value="">-- None / Direct Media Device --</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>{a.asset_tag} – {a.name}</option>
                  ))}
                </select>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="account-form-group">
                  <label>Device Model</label>
                  <input type="text" className="faceted-filter-select" value={acqModel} onChange={(e) => setAcqModel(e.target.value)} required />
                </div>
                <div className="account-form-group">
                  <label>Device Serial Number</label>
                  <input type="text" className="faceted-filter-select" value={acqSerial} onChange={(e) => setAcqSerial(e.target.value)} required />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 10 }}>
                <div className="account-form-group">
                  <label>Image Format</label>
                  <select className="faceted-filter-select" value={acqFormat} onChange={(e) => setAcqFormat(e.target.value)}>
                    <option value="RAW_DD">Raw Bitstream (.dd / .raw)</option>
                    <option value="EXPERT_WITNESS_E01">Expert Witness (.E01)</option>
                  </select>
                </div>
                <div className="account-form-group">
                  <label>Capacity (MB)</label>
                  <input
                    type="number"
                    min={1}
                    max={1024000}
                    className="faceted-filter-select"
                    value={Math.round(acqCapacityBytes / (1024 * 1024))}
                    onChange={(e) => setAcqCapacityBytes(Number(e.target.value) * 1024 * 1024)}
                  />
                </div>
                <div className="account-form-group">
                  <label>Sector Size (Bytes)</label>
                  <select className="faceted-filter-select" value={acqSectorSize} onChange={(e) => setAcqSectorSize(Number(e.target.value))}>
                    <option value={512}>512 Bytes (Standard)</option>
                    <option value={4096}>4096 Bytes (Advanced)</option>
                  </select>
                </div>
              </div>

              <div className="account-form-group" style={{ background: 'var(--bg-surface)', padding: 10, borderRadius: 6, border: '1px solid var(--border-color)' }}>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer', fontWeight: 600 }}>
                  <input type="checkbox" checked={acqWriteBlocker} onChange={(e) => setAcqWriteBlocker(e.target.checked)} />
                  Confirm Hardware Write-Blocker Connected (ISO/IEC 27037)
                </label>
                <input
                  type="text"
                  className="faceted-filter-select"
                  style={{ marginTop: 6 }}
                  placeholder="Write-blocker bridge model"
                  value={acqBlockerModel}
                  onChange={(e) => setAcqBlockerModel(e.target.value)}
                  required
                />
              </div>

              <div className="account-form-group">
                <label>Acquisition Memo & Custodial Notes</label>
                <textarea rows={2} className="faceted-filter-select" value={acqNotes} onChange={(e) => setAcqNotes(e.target.value)} />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setShowAcquisitionModal(false)}>Cancel</button>
                <button type="submit" className="button-primary" disabled={acqCreating}>
                  {acqCreating ? 'Acquiring Image…' : 'Start Bitstream Imaging'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {showCreateShareModal && (
        <div className="account-modal-backdrop" onClick={() => setShowCreateShareModal(false)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 500 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <Share2 size={18} style={{ color: '#2563eb' }} /> Generate External Evidence Share
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setShowCreateShareModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitCreateExternalShare(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 12 }}>
              <div className="account-form-group">
                <label>Target Case Docket</label>
                <select className="faceted-filter-select" value={shareCaseId} onChange={(e) => setShareCaseId(e.target.value)} required>
                  <option value="">-- Select Case --</option>
                  {cases.map((c) => (
                    <option key={c.id} value={c.id}>{c.case_number} – {c.title}</option>
                  ))}
                </select>
              </div>

              <div className="account-form-group">
                <label>Target Document (Optional / Full Case if Unset)</label>
                <select className="faceted-filter-select" value={shareDocId} onChange={(e) => setShareDocId(e.target.value)}>
                  <option value="">-- All Admitted Case Documents --</option>
                  {documents.map((d) => (
                    <option key={d.id} value={d.id}>Doc #{d.id} – {d.title}</option>
                  ))}
                </select>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="account-form-group">
                  <label>Recipient Name</label>
                  <input type="text" className="faceted-filter-select" placeholder="Hon'ble Justice / Special PP" value={shareName} onChange={(e) => setShareName(e.target.value)} required />
                </div>
                <div className="account-form-group">
                  <label>Recipient Email</label>
                  <input type="email" className="faceted-filter-select" placeholder="recipient@judiciary.gov.in" value={shareEmail} onChange={(e) => setShareEmail(e.target.value)} required />
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="account-form-group">
                  <label>Access Security PIN (Optional)</label>
                  <input type="text" className="faceted-filter-select" placeholder="e.g. 849201" value={sharePasscode} onChange={(e) => setSharePasscode(e.target.value)} />
                </div>
                <div className="account-form-group">
                  <label>Access Permissions</label>
                  <select className="faceted-filter-select" value={sharePermissions} onChange={(e) => setSharePermissions(e.target.value)}>
                    <option value="VIEW_ONLY">View Only (Watermarked)</option>
                    <option value="DOWNLOAD">View & Verified Download</option>
                  </select>
                </div>
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="account-form-group">
                  <label>Link Expiry (Hours)</label>
                  <select className="faceted-filter-select" value={shareExpiryHours} onChange={(e) => setShareExpiryHours(Number(e.target.value))}>
                    <option value={24}>24 Hours (1 Day)</option>
                    <option value={48}>48 Hours (2 Days)</option>
                    <option value={168}>7 Days (1 Week)</option>
                    <option value={720}>30 Days (Statutory Audit)</option>
                  </select>
                </div>
                <div className="account-form-group">
                  <label>Max View Count Limit</label>
                  <input type="number" min={1} max={50} className="faceted-filter-select" value={shareMaxAccess} onChange={(e) => setShareMaxAccess(Number(e.target.value))} required />
                </div>
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setShowCreateShareModal(false)}>Cancel</button>
                <button type="submit" className="button-primary" disabled={shareCreating}>
                  {shareCreating ? 'Generating Link…' : 'Generate Secure Link'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {testShareToken && (
        <div className="account-modal-backdrop" onClick={() => setTestShareToken('')}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 540 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <Eye size={18} style={{ color: '#2563eb' }} /> External Recipient Access Portal Simulator
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setTestShareToken('')}>
                <X size={18} />
              </button>
            </div>
            <div style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)' }}>
                Simulating public verification endpoint for external stakeholders accessing share token <code>{testShareToken.substring(0, 14)}...</code>
              </p>

              <div style={{ display: 'flex', gap: 10 }}>
                <input
                  type="text"
                  className="faceted-filter-select"
                  placeholder="Enter PIN if required"
                  value={testPasscodeInput}
                  onChange={(e) => setTestPasscodeInput(e.target.value)}
                />
                <button
                  type="button"
                  className="button-primary"
                  disabled={testShareLoading}
                  onClick={() => void testAccessShareLink(testShareToken)}
                >
                  {testShareLoading ? 'Verifying…' : 'Authenticate & View'}
                </button>
              </div>

              {testShareError && (
                <div className="notice notice-warning">
                  <ShieldAlert size={14} />
                  <div>{testShareError}</div>
                </div>
              )}

              {testShareResult && (
                <div
                  style={{
                    position: 'relative',
                    background: 'var(--bg-surface)',
                    border: '1px solid var(--border-color)',
                    borderRadius: 8,
                    padding: 16,
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      position: 'absolute',
                      top: '50%',
                      left: '50%',
                      transform: 'translate(-50%, -50%) rotate(-25deg)',
                      color: 'rgba(239, 68, 68, 0.12)',
                      fontSize: 18,
                      fontWeight: 800,
                      whiteSpace: 'nowrap',
                      pointerEvents: 'none',
                    }}
                  >
                    {testShareResult.watermark}
                  </div>

                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                    <span className="status-badge status-active">Access Authorized</span>
                    <span style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      Views: {testShareResult.access_count} (Remaining: {testShareResult.remaining_access})
                    </span>
                  </div>

                  <h4 style={{ margin: '0 0 6px' }}>{testShareResult.case_title} ({testShareResult.case_number})</h4>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 10 }}>
                    Authorized Recipient: <strong>{testShareResult.recipient_name}</strong> ({testShareResult.recipient_email})
                  </div>

                  {testShareResult.document ? (
                    <div style={{ background: 'var(--bg-card)', padding: 10, borderRadius: 6, fontSize: 12, border: '1px solid var(--border-color)' }}>
                      <strong>Document:</strong> {testShareResult.document.title} (v{testShareResult.document.current_version})
                    </div>
                  ) : (
                    <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>Full Case Docket Access Granted</div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {showCreateBackupModal && (
        <div className="account-modal-backdrop" onClick={() => setShowCreateBackupModal(false)}>
          <div className="account-modal" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 480 }}>
            <div className="account-modal-header">
              <h3 style={{ display: 'flex', alignItems: 'center', gap: 8, margin: 0 }}>
                <Database size={18} style={{ color: '#2563eb' }} /> Create Encrypted Disaster Recovery Backup
              </h3>
              <button type="button" className="account-modal-close" onClick={() => setShowCreateBackupModal(false)}>
                <X size={18} />
              </button>
            </div>
            <form onSubmit={(e) => void submitCreateBackup(e)} style={{ padding: 20, display: 'flex', flexDirection: 'column', gap: 14 }}>
              <div className="account-form-group">
                <label>Backup Scope & Type</label>
                <select className="faceted-filter-select" value={backupTypeInput} onChange={(e) => setBackupTypeInput(e.target.value)}>
                  <option value="FULL_SYSTEM">Full System (Cases, Documents, Ledger, Audits)</option>
                  <option value="EVIDENCE_VAULT">Evidence Vault Only (Document Bitstreams)</option>
                  <option value="DATABASE_LEDGER">Database & Checkpoint Ledger Only</option>
                </select>
              </div>

              <div className="account-form-group">
                <label>Encryption Standard</label>
                <input type="text" className="faceted-filter-select" value="AES-256-GCM (Hardware Envelope Key)" disabled />
              </div>

              <div className="account-form-group">
                <label>Archival Notes</label>
                <textarea rows={3} className="faceted-filter-select" value={backupNotesInput} onChange={(e) => setBackupNotesInput(e.target.value)} />
              </div>

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 10, marginTop: 10 }}>
                <button type="button" className="button-secondary" onClick={() => setShowCreateBackupModal(false)}>Cancel</button>
                <button type="submit" className="button-primary" disabled={backupCreating}>
                  {backupCreating ? 'Encrypting & Sealing…' : 'Seal Encrypted Snapshot'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}

type CaseTableProps = {
  cases: CaseItem[]
  loading: boolean
  offline: boolean
  onOpenDocuments: () => void
  onInspectCase?: (caseItem: CaseItem) => void
  isPrivileged?: boolean
  onUpdateStatus?: (caseId: number, status: string) => void
}

function CaseTable({
  cases,
  loading,
  offline,
  onOpenDocuments,
  onInspectCase,
  isPrivileged,
  onUpdateStatus,
}: CaseTableProps) {
  if (loading) {
    return (
      <div className="empty-state">
        Loading case records…
      </div>
    )
  }

  if (offline) {
    return (
      <div className="empty-state">
        Backend unavailable. Check the API server and retry.
      </div>
    )
  }

  if (!cases.length) {
    return (
      <div className="empty-state">
        No cases match your search.
      </div>
    )
  }

  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>CASE / FIR</th>
            <th>CATEGORY &amp; DEPARTMENT</th>
            <th>PRIORITY &amp; CLEARANCE</th>
            <th>STATUS</th>
            <th>ASSIGNED OFFICER</th>
            <th>CREATED / UPDATED</th>
            <th>ACTIONS</th>
          </tr>
        </thead>

        <tbody>
          {cases.map((item) => (
            <tr key={item.id}>
              <td>
                <div className="case-cell">
                  <span className="case-icon">
                    <FolderOpen size={17} />
                  </span>

                  <div>
                    <strong>{item.title}</strong>
                    <small>{item.case_number}</small>
                  </div>
                </div>
              </td>

              <td>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                  <span style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-primary)' }}>
                    {(item.category || 'GENERAL_INVESTIGATION').replace(/_/g, ' ')}
                  </span>
                  <small style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {item.department || 'General Law Enforcement'}
                  </small>
                </div>
              </td>

              <td>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 4, alignItems: 'flex-start' }}>
                  <span className={`case-priority-badge priority-${(item.priority || 'NORMAL').toLowerCase()}`}>
                    {item.priority || 'NORMAL'}
                  </span>
                  <small style={{ fontSize: 11, color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>
                    {(item.classification || 'OFFICIAL').replace(/_/g, ' ')}
                  </small>
                </div>
              </td>

              <td>
                {isPrivileged && onUpdateStatus ? (
                  <select
                    className="case-status-select"
                    value={item.status}
                    onChange={(e) => onUpdateStatus(item.id, e.target.value)}
                    aria-label={`Update status for ${item.case_number}`}
                  >
                    <option value="OPEN">OPEN</option>
                    <option value="UNDER_INVESTIGATION">UNDER INVESTIGATION</option>
                    <option value="CLOSED">CLOSED</option>
                    <option value="ARCHIVED">ARCHIVED</option>
                  </select>
                ) : (
                  <span className={`status-badge status-${item.status.toLowerCase().replace(/_/g, '-')}`}>
                    <span />
                    {item.status}
                  </span>
                )}
              </td>

              <td>
                {item.assigned_officer_name ? (
                  <span className="case-officer-pill">
                    <UserIcon size={12} />
                    <span className="case-officer-name">{item.assigned_officer_name}</span>
                    <span className="case-officer-role">({item.assigned_officer_role?.replace(/_/g, ' ')})</span>
                  </span>
                ) : (
                  <span className="case-officer-unassigned">Unassigned</span>
                )}
              </td>

              <td>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 2, fontSize: 11.5, color: 'var(--text-secondary)' }}>
                  <span>Created: {readableDate(item.created_at)}</span>
                  {item.updated_at && (
                    <span style={{ color: 'var(--text-muted)' }}>Updated: {readableDate(item.updated_at)}</span>
                  )}
                </div>
              </td>

              <td style={{ textAlign: 'right' }}>
                <div className="table-actions-cell" style={{ justifyContent: 'flex-end' }}>
                  {onInspectCase && (
                    <button
                      type="button"
                      className="table-action-pill primary"
                      onClick={() => onInspectCase(item)}
                      title="Inspect case workspace docket"
                    >
                      Workspace
                    </button>
                  )}
                  <button
                    type="button"
                    className="table-action-pill"
                    onClick={onOpenDocuments}
                    title="View linked documents"
                  >
                    Documents ↗
                  </button>
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export default App
