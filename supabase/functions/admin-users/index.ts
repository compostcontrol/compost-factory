// Supabase Edge Function: admin-users
// إدارة حسابات المستخدمين (إنشاء / تعديل / إيقاف / تغيير كلمة مرور / حذف) – لمسؤول النظام فقط.
// تستخدم مفتاح service_role المتاح تلقائياً داخل Supabase ولا يظهر أبداً في المتصفح.
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { ...cors, "Content-Type": "application/json" } });

const ROLES = ["manager", "accountant", "technical", "foreman"];

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  if (req.method !== "POST") return json({ error: "Method not allowed" }, 405);

  const url = Deno.env.get("SUPABASE_URL")!;
  const anon = Deno.env.get("SUPABASE_ANON_KEY")!;
  const service = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;

  // 1) من الذي يطلب؟
  const authHeader = req.headers.get("Authorization") ?? "";
  const asCaller = createClient(url, anon, { global: { headers: { Authorization: authHeader } } });
  const { data: { user }, error: uErr } = await asCaller.auth.getUser();
  if (uErr || !user) return json({ error: "يجب تسجيل الدخول / Not signed in" }, 401);

  const admin = createClient(url, service, { auth: { persistSession: false } });
  const { data: me } = await admin.from("profiles").select("is_admin, active").eq("id", user.id).maybeSingle();
  if (!me || !me.is_admin || !me.active) return json({ error: "هذه العملية لمسؤول النظام فقط / Admins only" }, 403);

  let b: Record<string, unknown>;
  try { b = await req.json(); } catch { return json({ error: "Bad JSON" }, 400); }
  const action = String(b.action ?? "");

  try {
    if (action === "list") {
      const { data, error } = await admin.from("profiles").select("*").order("created_at");
      if (error) throw error;
      return json({ users: data });
    }

    if (action === "create") {
      const email = String(b.email ?? "").trim().toLowerCase();
      const password = String(b.password ?? "");
      const role = String(b.role ?? "");
      if (!email || password.length < 8) return json({ error: "البريد وكلمة مرور (8 أحرف على الأقل) مطلوبة" }, 400);
      if (!ROLES.includes(role)) return json({ error: "دور غير صحيح" }, 400);
      const { data: created, error } = await admin.auth.admin.createUser({
        email, password, email_confirm: true, user_metadata: { full_name: b.full_name ?? "" },
      });
      if (error) {
        const msg = /already|registered|exists/i.test(error.message) ? "هذا البريد مسجل بالفعل / Email already registered" : error.message;
        return json({ error: msg }, 400);
      }
      const { error: pErr } = await admin.from("profiles").insert({
        id: created.user.id, email, full_name: String(b.full_name ?? ""), role, is_admin: !!b.is_admin, active: true,
      });
      if (pErr) { await admin.auth.admin.deleteUser(created.user.id); throw pErr; }
      return json({ ok: true, id: created.user.id });
    }

    const id = String(b.id ?? "");
    if (!id) return json({ error: "id مطلوب" }, 400);

    if (action === "update") {
      if (id === user.id && (b.is_admin === false || b.active === false))
        return json({ error: "لا يمكنك إيقاف حسابك أو إزالة صلاحية المسؤول عن نفسك" }, 400);
      const patch: Record<string, unknown> = {};
      if (typeof b.full_name === "string") patch.full_name = b.full_name;
      if (typeof b.role === "string") { if (!ROLES.includes(b.role)) return json({ error: "دور غير صحيح" }, 400); patch.role = b.role; }
      if (typeof b.is_admin === "boolean") patch.is_admin = b.is_admin;
      if (typeof b.active === "boolean") patch.active = b.active;
      const { error } = await admin.from("profiles").update(patch).eq("id", id);
      if (error) throw error;
      if (typeof b.active === "boolean") {
        // الحساب الموقوف لا يستطيع تسجيل الدخول نهائياً حتى يُعاد تفعيله
        const { error: bErr } = await admin.auth.admin.updateUserById(id, { ban_duration: b.active ? "none" : "876000h" });
        if (bErr) throw bErr;
      }
      return json({ ok: true });
    }

    if (action === "reset_password") {
      const password = String(b.password ?? "");
      if (password.length < 8) return json({ error: "كلمة المرور 8 أحرف على الأقل" }, 400);
      const { error } = await admin.auth.admin.updateUserById(id, { password });
      if (error) throw error;
      return json({ ok: true });
    }

    if (action === "delete") {
      if (id === user.id) return json({ error: "لا يمكنك حذف حسابك" }, 400);
      const { error } = await admin.auth.admin.deleteUser(id); // يحذف ملف المستخدم تلقائياً (on delete cascade)
      if (error) throw error;
      return json({ ok: true });
    }

    return json({ error: "Unknown action" }, 400);
  } catch (e) {
    return json({ error: (e as Error).message ?? String(e) }, 500);
  }
});
