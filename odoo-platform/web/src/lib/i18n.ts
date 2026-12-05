import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';

export type SupportedLocale = 'en' | 'fr' | 'es' | 'de' | 'pt' | 'it' | 'ar';

export const SUPPORTED_LOCALES: ReadonlyArray<{
  code: SupportedLocale;
  label: string;
  nativeLabel: string;
  rtl: boolean;
}> = [
  { code: 'en', label: 'English', nativeLabel: 'EN', rtl: false },
  { code: 'fr', label: 'French', nativeLabel: 'FR', rtl: false },
  { code: 'es', label: 'Spanish', nativeLabel: 'ES', rtl: false },
  { code: 'de', label: 'German', nativeLabel: 'DE', rtl: false },
  { code: 'pt', label: 'Portuguese', nativeLabel: 'PT', rtl: false },
  { code: 'it', label: 'Italian', nativeLabel: 'IT', rtl: false },
  { code: 'ar', label: 'Arabic (RTL)', nativeLabel: 'العربية', rtl: true },
];

export const LOCALE_STORAGE_KEY = 'polo-locale';

export function isRtlLocale(locale: SupportedLocale): boolean {
  return locale === 'ar';
}

export function applyLocaleToDocument(locale: SupportedLocale): void {
  if (typeof document === 'undefined') return;
  document.documentElement.setAttribute('lang', locale);
  document.documentElement.setAttribute('dir', isRtlLocale(locale) ? 'rtl' : 'ltr');
}

type TranslationKey =
  | 'nav.dashboard'
  | 'nav.accounts'
  | 'nav.pipeline'
  | 'nav.bidMatrix'
  | 'nav.rfp'
  | 'nav.kam'
  | 'nav.serum'
  | 'nav.odooBackOffice'
  | 'topbar.searchPlaceholder'
  | 'topbar.commandPalette'
  | 'topbar.themeLight'
  | 'topbar.themeDark'
  | 'topbar.openOdoo'
  | 'common.loading'
  | 'common.retry'
  | 'common.empty'
  | 'common.close'
  | 'common.save'
  | 'common.cancel'
  | 'common.approve'
  | 'common.reject'
  | 'common.accept'
  | 'common.dismiss'
  | 'dashboard.title'
  | 'dashboard.subtitle'
  | 'accounts.title'
  | 'pipeline.title'
  | 'bidMatrix.title'
  | 'rfp.title'
  | 'kam.title'
  | 'serum.title';

const DICTIONARIES: Record<SupportedLocale, Record<TranslationKey, string>> = {
  en: {
    'nav.dashboard': 'Cockpit',
    'nav.accounts': 'Accounts 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Bid / No-Bid',
    'nav.rfp': 'RFP Workspace',
    'nav.kam': 'KAM Cockpit',
    'nav.serum': 'SERUM Control',
    'nav.odooBackOffice': 'Odoo 18 Back-Office',
    'topbar.searchPlaceholder': 'Search deals, accounts, RFP facts, tools...',
    'topbar.commandPalette': 'Command Palette',
    'topbar.themeLight': 'Switch to light theme',
    'topbar.themeDark': 'Switch to dark theme',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Loading workspace data...',
    'common.retry': 'Retry',
    'common.empty': 'No records match your filters.',
    'common.close': 'Close',
    'common.save': 'Save',
    'common.cancel': 'Cancel',
    'common.approve': 'Approve',
    'common.reject': 'Reject',
    'common.accept': 'Accept',
    'common.dismiss': 'Dismiss',
    'dashboard.title': 'Pre-Sales Executive Cockpit',
    'dashboard.subtitle': 'Live weighted pipeline, bid velocity & SERUM governance posture',
    'accounts.title': 'Account 360° Cockpit',
    'pipeline.title': 'Bid Pipeline & Opportunities',
    'bidMatrix.title': 'Bid / No-Bid Qualification Matrix',
    'rfp.title': 'RFP Automation & BidFact Ledger',
    'kam.title': 'Key Account Management Cockpit',
    'serum.title': 'SERUM AI Governance & Control Plane',
  },
  fr: {
    'nav.dashboard': 'Cockpit',
    'nav.accounts': 'Comptes 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Go / No-Go',
    'nav.rfp': 'Atelier AO / RFP',
    'nav.kam': 'Cockpit KAM',
    'nav.serum': 'Contrôle SERUM',
    'nav.odooBackOffice': 'Back-Office Odoo 18',
    'topbar.searchPlaceholder': 'Rechercher opportunités, comptes, BidFacts...',
    'topbar.commandPalette': 'Palette de commandes',
    'topbar.themeLight': 'Passer en mode clair',
    'topbar.themeDark': 'Passer en mode sombre',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Chargement des données...',
    'common.retry': 'Réessayer',
    'common.empty': 'Aucun enregistrement ne correspond.',
    'common.close': 'Fermer',
    'common.save': 'Enregistrer',
    'common.cancel': 'Annuler',
    'common.approve': 'Approuver',
    'common.reject': 'Rejeter',
    'common.accept': 'Accepter',
    'common.dismiss': 'Écarter',
    'dashboard.title': 'Cockpit Direction Avant-Vente',
    'dashboard.subtitle': 'Pipeline pondéré, vélocité AO et gouvernance SERUM',
    'accounts.title': 'Cockpit Compte 360°',
    'pipeline.title': 'Pipeline & Opportunités',
    'bidMatrix.title': 'Matrice Go / No-Go (10 critères)',
    'rfp.title': 'Automatisation RFP & Registre BidFact',
    'kam.title': 'Cockpit Grands Comptes (KAM)',
    'serum.title': 'Plan de Contrôle & Gouvernance IA SERUM',
  },
  es: {
    'nav.dashboard': 'Panel',
    'nav.accounts': 'Cuentas 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Bid / No-Bid',
    'nav.rfp': 'Espacio RFP',
    'nav.kam': 'Panel KAM',
    'nav.serum': 'Control SERUM',
    'nav.odooBackOffice': 'Odoo 18 Back-Office',
    'topbar.searchPlaceholder': 'Buscar oportunidades, cuentas, RFP...',
    'topbar.commandPalette': 'Paleta de comandos',
    'topbar.themeLight': 'Cambiar a tema claro',
    'topbar.themeDark': 'Cambiar a tema oscuro',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Cargando datos...',
    'common.retry': 'Reintentar',
    'common.empty': 'Sin resultados para estos filtros.',
    'common.close': 'Cerrar',
    'common.save': 'Guardar',
    'common.cancel': 'Cancelar',
    'common.approve': 'Aprobar',
    'common.reject': 'Rechazar',
    'common.accept': 'Aceptar',
    'common.dismiss': 'Descartar',
    'dashboard.title': 'Panel Ejecutivo Preventa',
    'dashboard.subtitle': 'Pipeline ponderado, licitaciones activas y gobernanza SERUM',
    'accounts.title': 'Panel de Cuenta 360°',
    'pipeline.title': 'Pipeline y Oportunidades',
    'bidMatrix.title': 'Matriz Bid / No-Bid',
    'rfp.title': 'Automatización RFP y BidFacts',
    'kam.title': 'Panel KAM de Cuentas Clave',
    'serum.title': 'Plano de Control SERUM IA',
  },
  de: {
    'nav.dashboard': 'Cockpit',
    'nav.accounts': 'Kunden 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Bid / No-Bid',
    'nav.rfp': 'RFP-Arbeitsbereich',
    'nav.kam': 'KAM-Cockpit',
    'nav.serum': 'SERUM-Steuerung',
    'nav.odooBackOffice': 'Odoo 18 Back-Office',
    'topbar.searchPlaceholder': 'Deals, Accounts, BidFacts suchen...',
    'topbar.commandPalette': 'Befehlspalette',
    'topbar.themeLight': 'Helles Design aktivieren',
    'topbar.themeDark': 'Dunkles Design aktivieren',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Daten werden geladen...',
    'common.retry': 'Erneut versuchen',
    'common.empty': 'Keine Einträge gefunden.',
    'common.close': 'Schließen',
    'common.save': 'Speichern',
    'common.cancel': 'Abbrechen',
    'common.approve': 'Genehmigen',
    'common.reject': 'Ablehnen',
    'common.accept': 'Übernehmen',
    'common.dismiss': 'Verwerfen',
    'dashboard.title': 'Pre-Sales Executive Cockpit',
    'dashboard.subtitle': 'Gewichtete Pipeline, Angebotsgeschwindigkeit & SERUM-Status',
    'accounts.title': 'Account 360° Cockpit',
    'pipeline.title': 'Pipeline & Chancen',
    'bidMatrix.title': 'Bid / No-Bid Bewertungsmatrix',
    'rfp.title': 'RFP-Automatisierung & BidFact-Register',
    'kam.title': 'Key Account Management Cockpit',
    'serum.title': 'SERUM KI-Governance & Control Plane',
  },
  pt: {
    'nav.dashboard': 'Cockpit',
    'nav.accounts': 'Contas 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Bid / No-Bid',
    'nav.rfp': 'Espaço RFP',
    'nav.kam': 'Cockpit KAM',
    'nav.serum': 'Controle SERUM',
    'nav.odooBackOffice': 'Odoo 18 Back-Office',
    'topbar.searchPlaceholder': 'Pesquisar negócios, contas, BidFacts...',
    'topbar.commandPalette': 'Paleta de comandos',
    'topbar.themeLight': 'Tema claro',
    'topbar.themeDark': 'Tema escuro',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Carregando dados...',
    'common.retry': 'Tentar novamente',
    'common.empty': 'Nenhum registro encontrado.',
    'common.close': 'Fechar',
    'common.save': 'Salvar',
    'common.cancel': 'Cancelar',
    'common.approve': 'Aprovar',
    'common.reject': 'Rejeitar',
    'common.accept': 'Aceitar',
    'common.dismiss': 'Descartar',
    'dashboard.title': 'Cockpit Executivo de Pré-Vendas',
    'dashboard.subtitle': 'Pipeline ponderado, propostas ativas e governança SERUM',
    'accounts.title': 'Cockpit Conta 360°',
    'pipeline.title': 'Pipeline e Oportunidades',
    'bidMatrix.title': 'Matriz Bid / No-Bid',
    'rfp.title': 'Automação RFP e Livro BidFact',
    'kam.title': 'Cockpit KAM de Contas-Chave',
    'serum.title': 'Governança IA SERUM',
  },
  it: {
    'nav.dashboard': 'Cockpit',
    'nav.accounts': 'Account 360°',
    'nav.pipeline': 'Pipeline',
    'nav.bidMatrix': 'Bid / No-Bid',
    'nav.rfp': 'Workspace RFP',
    'nav.kam': 'Cockpit KAM',
    'nav.serum': 'Controllo SERUM',
    'nav.odooBackOffice': 'Odoo 18 Back-Office',
    'topbar.searchPlaceholder': 'Cerca opportunità, account, BidFact...',
    'topbar.commandPalette': 'Palette comandi',
    'topbar.themeLight': 'Tema chiaro',
    'topbar.themeDark': 'Tema scuro',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'Caricamento dati...',
    'common.retry': 'Riprova',
    'common.empty': 'Nessun record trovato.',
    'common.close': 'Chiudi',
    'common.save': 'Salva',
    'common.cancel': 'Annulla',
    'common.approve': 'Approva',
    'common.reject': 'Rifiuta',
    'common.accept': 'Accetta',
    'common.dismiss': 'Scarta',
    'dashboard.title': 'Cockpit Direzionale Pre-Sales',
    'dashboard.subtitle': 'Pipeline ponderata, gare attive e governance SERUM',
    'accounts.title': 'Cockpit Account 360°',
    'pipeline.title': 'Pipeline e Opportunità',
    'bidMatrix.title': 'Matrice Bid / No-Bid',
    'rfp.title': 'Automazione RFP e Registro BidFact',
    'kam.title': 'Cockpit KAM',
    'serum.title': 'Governance IA SERUM',
  },
  ar: {
    'nav.dashboard': 'لوحة القيادة',
    'nav.accounts': 'الحسابات 360°',
    'nav.pipeline': 'مسار الصفقات',
    'nav.bidMatrix': 'قرار العطاء',
    'nav.rfp': 'مساحة المناقصات',
    'nav.kam': 'حسابات KAM',
    'nav.serum': 'حوكمة SERUM',
    'nav.odooBackOffice': 'نظام Odoo 18',
    'topbar.searchPlaceholder': 'ابحث في الصفقات والحسابات وحقائق العطاء...',
    'topbar.commandPalette': 'لوحة الأوامر',
    'topbar.themeLight': 'التبديل للوضع الفاتح',
    'topbar.themeDark': 'التبديل للوضع الداكن',
    'topbar.openOdoo': 'Odoo 18',
    'common.loading': 'جارٍ تحميل البيانات...',
    'common.retry': 'إعادة المحاولة',
    'common.empty': 'لا توجد سجلات مطابقة.',
    'common.close': 'إغلاق',
    'common.save': 'حفظ',
    'common.cancel': 'إلغاء',
    'common.approve': 'اعتماد',
    'common.reject': 'رفض',
    'common.accept': 'قبول',
    'common.dismiss': 'استبعاد',
    'dashboard.title': 'لوحة قيادة ما قبل البيع',
    'dashboard.subtitle': 'قيمة الصفقات المرجّحة وسرعة العطاءات وحوكمة SERUM',
    'accounts.title': 'لوحة الحساب الشاملة 360°',
    'pipeline.title': 'مسار الصفقات والفرص',
    'bidMatrix.title': 'مصفوفة قرار العطاء (10 معايير)',
    'rfp.title': 'أتمتة المناقصات وسجل BidFact',
    'kam.title': 'لوحة إدارة الحسابات الرئيسية KAM',
    'serum.title': 'لوحة تحكم وحوكمة الذكاء الاصطناعي SERUM',
  },
};

interface I18nContextValue {
  locale: SupportedLocale;
  dir: 'ltr' | 'rtl';
  setLocale: (next: SupportedLocale) => void;
  t: (key: TranslationKey) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function readInitialLocale(): SupportedLocale {
  if (typeof window === 'undefined') return 'en';
  try {
    const saved = window.localStorage.getItem(LOCALE_STORAGE_KEY);
    if (saved && SUPPORTED_LOCALES.some((l) => l.code === saved)) {
      return saved as SupportedLocale;
    }
  } catch {
    // Ignore storage access restrictions
  }
  return 'en';
}

export const I18nProvider: React.FC<{ children: React.ReactNode; initialLocale?: SupportedLocale }> = ({
  children,
  initialLocale,
}) => {
  const [locale, setLocaleState] = useState<SupportedLocale>(() => initialLocale ?? readInitialLocale());

  const setLocale = useCallback((next: SupportedLocale) => {
    setLocaleState(next);
    applyLocaleToDocument(next);
    try {
      window.localStorage.setItem(LOCALE_STORAGE_KEY, next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  useEffect(() => {
    applyLocaleToDocument(locale);
  }, [locale]);

  const t = useCallback(
    (key: TranslationKey): string => DICTIONARIES[locale][key] ?? DICTIONARIES.en[key],
    [locale],
  );

  return React.createElement(
    I18nContext.Provider,
    {
      value: {
        locale,
        dir: isRtlLocale(locale) ? 'rtl' : 'ltr',
        setLocale,
        t,
      },
    },
    children,
  );
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used within I18nProvider');
  }
  return ctx;
}
