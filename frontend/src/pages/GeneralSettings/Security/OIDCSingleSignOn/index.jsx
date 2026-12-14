import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { Copy } from "@phosphor-icons/react";
import System from "@/models/system";
import showToast from "@/utils/toast";
import paths from "@/utils/paths";
import CTAButton from "@/components/lib/CTAButton";
import Toggle from "@/components/lib/Toggle";
import PasswordInput from "@/components/lib/PasswordInput";
import RoleSelect, { useAssignableRoles } from "@/components/RoleSelect";
import useUser from "@/hooks/useUser";

const INPUT_CLASS =
  "border-none bg-theme-settings-input-bg text-white text-sm rounded-lg focus:outline-primary-button active:outline-primary-button outline-none block w-full p-2.5 placeholder:text-theme-settings-input-placeholder";

/**
 * Admin settings for signing in with an OpenID Connect provider. Only shown
 * in multi-user mode, to admins, since only they may change these keys.
 */
export default function OIDCSingleSignOn() {
  const { t } = useTranslation();
  const { user } = useUser();
  const { roles } = useAssignableRoles(user, {
    builtIn: ["default", "manager"],
  });
  const [settings, setSettings] = useState(null);
  const [defaultRole, setDefaultRole] = useState("default");
  const [autoProvision, setAutoProvision] = useState(true);
  const [linkByEmail, setLinkByEmail] = useState(false);
  const [hasChanges, setHasChanges] = useState(false);
  const [saving, setSaving] = useState(false);
  const redirectUri = settings?.OIDCRedirectUri || paths.sso.oidcCallback();

  useEffect(() => {
    System.keys().then((keys) => {
      setSettings(keys || {});
      setDefaultRole(keys?.OIDCDefaultRole || "default");
      setAutoProvision(keys?.OIDCAutoProvision ?? true);
      setLinkByEmail(!!keys?.OIDCLinkByEmail);
    });
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSaving(true);
    const form = new FormData(e.target);
    const data = {
      OIDCIssuer: form.get("OIDCIssuer").trim(),
      OIDCClientId: form.get("OIDCClientId").trim(),
      OIDCScopes: form.get("OIDCScopes").trim(),
      OIDCButtonLabel: form.get("OIDCButtonLabel").trim(),
      OIDCDefaultRole: defaultRole,
      OIDCAutoProvision: String(autoProvision),
      OIDCLinkByEmail: String(linkByEmail),
    };
    // A saved secret is shown masked; only send it when it was changed.
    const secret = form.get("OIDCClientSecret");
    if (secret !== null && !/^\*+$/.test(secret))
      data.OIDCClientSecret = secret.trim();

    const { error } = await System.updateSystem(data);
    setSaving(false);
    if (error) {
      showToast(error, "error");
      return;
    }
    showToast(t("security.oidc.saved"), "success");
    setHasChanges(false);
    setSettings(await System.keys());
  };

  if (!settings) return null;
  const changed = () => setHasChanges(true);

  return (
    <form
      onSubmit={handleSubmit}
      onChange={changed}
      className="flex flex-col w-full px-1 md:pl-6 md:pr-[50px]"
    >
      <div className="w-full flex flex-col gap-y-1 pb-6 border-white light:border-theme-sidebar-border border-b-2 border-opacity-10">
        <div className="w-full flex flex-col gap-y-1">
          <div className="items-center flex gap-x-4">
            <p className="text-base font-bold text-white mt-6">
              {t("security.oidc.title")}
            </p>
            {settings.OIDCEnabled && (
              <span className="mt-6 text-xs font-semibold px-2 py-0.5 rounded-full bg-green-500/20 text-green-400 light:text-green-700">
                {t("security.oidc.active")}
              </span>
            )}
          </div>
          <p className="text-xs leading-[18px] font-base text-white text-opacity-60">
            {t("security.oidc.description")}
          </p>
        </div>
        {hasChanges && (
          <div className="flex justify-end">
            <CTAButton type="submit" className="mt-3 mr-0 -mb-20 z-10">
              {saving ? t("common.saving") : t("common.save")}
            </CTAButton>
          </div>
        )}

        <div className="w-full flex flex-col gap-y-5 mt-6 max-w-[640px]">
          <div>
            <label className="text-white text-sm font-semibold block mb-2">
              {t("security.oidc.redirect-uri")}
            </label>
            <div className="flex items-center gap-x-2">
              <code className="text-white text-opacity-80 text-xs bg-theme-settings-input-bg rounded-lg p-2.5 w-full break-all">
                {redirectUri}
              </code>
              <button
                type="button"
                aria-label={t("chat_window.copy")}
                onClick={() => {
                  navigator.clipboard.writeText(redirectUri);
                  showToast(t("security.oidc.copied"), "success");
                }}
                className="text-white text-opacity-60 hover:text-opacity-100 p-2"
              >
                <Copy size={16} />
              </button>
            </div>
            <p className="text-white text-opacity-60 text-xs mt-2">
              {t("security.oidc.redirect-uri-help")}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <Field label={t("security.oidc.issuer")}>
              <input
                name="OIDCIssuer"
                type="url"
                className={INPUT_CLASS}
                placeholder="https://idp.example.com/realms/main"
                defaultValue={settings.OIDCIssuer || ""}
                autoComplete="off"
              />
            </Field>
            <Field label={t("security.oidc.client-id")}>
              <input
                name="OIDCClientId"
                type="text"
                className={INPUT_CLASS}
                placeholder="anythingllm"
                defaultValue={settings.OIDCClientId || ""}
                autoComplete="off"
              />
            </Field>
            <Field
              label={t("security.oidc.client-secret")}
              help={t("security.oidc.client-secret-help")}
            >
              <PasswordInput
                name="OIDCClientSecret"
                className={INPUT_CLASS}
                defaultValue={settings.OIDCClientSecret ? "*".repeat(20) : ""}
                autoComplete="off"
              />
            </Field>
            <Field label={t("security.oidc.scopes")}>
              <input
                name="OIDCScopes"
                type="text"
                className={INPUT_CLASS}
                defaultValue={settings.OIDCScopes || "openid email profile"}
                autoComplete="off"
              />
            </Field>
            <Field label={t("security.oidc.button-label")}>
              <input
                name="OIDCButtonLabel"
                type="text"
                className={INPUT_CLASS}
                defaultValue={settings.OIDCButtonLabel || ""}
                autoComplete="off"
              />
            </Field>
            <Field label={t("security.oidc.default-role")}>
              <RoleSelect
                name="OIDCDefaultRole"
                roles={roles}
                value={defaultRole}
                onChange={(role) => {
                  setDefaultRole(role);
                  changed();
                }}
              />
            </Field>
          </div>

          <Toggle
            size="md"
            label={t("security.oidc.auto-provision")}
            enabled={autoProvision}
            onChange={(checked) => {
              setAutoProvision(checked);
              changed();
            }}
          />
          <Toggle
            size="md"
            label={t("security.oidc.link-by-email")}
            description={t("security.oidc.link-by-email-help")}
            enabled={linkByEmail}
            onChange={(checked) => {
              setLinkByEmail(checked);
              changed();
            }}
          />
        </div>
      </div>
    </form>
  );
}

function Field({ label, help = null, children }) {
  return (
    <div>
      <label className="text-white text-sm font-semibold block mb-2">
        {label}
      </label>
      {children}
      {help && (
        <p className="text-white text-opacity-60 text-xs mt-2">{help}</p>
      )}
    </div>
  );
}
