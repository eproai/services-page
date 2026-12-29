CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;

-- ==================== TABLES ====================

-- 1. ADMINISTRATORS
CREATE TABLE public.portal_admins (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  phone TEXT DEFAULT '',
  password_hash TEXT NOT NULL,
  is_super_admin BOOLEAN NOT NULL DEFAULT FALSE,
  allowed_duties TEXT[] NOT NULL DEFAULT ARRAY['none'],
  status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. SERVICE BOOKING CUSTOMERS
CREATE TABLE public.portal_users (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Suspended')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. SERVICES CATALOG
CREATE TABLE public.portal_services (
  id BIGSERIAL PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  price NUMERIC(12, 2) NOT NULL DEFAULT 0,
  requires_docs BOOLEAN NOT NULL DEFAULT FALSE,
  needs_correction BOOLEAN NOT NULL DEFAULT FALSE,
  approval_status TEXT NOT NULL DEFAULT 'Approved' CHECK (approval_status IN ('Approved', 'Pending', 'Rejected')),
  added_by TEXT DEFAULT '',
  added_by_email TEXT DEFAULT '',
  added_by_phone TEXT DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 4. CUSTOMER ORDERS / BOOKINGS
CREATE SEQUENCE public.portal_order_seq START 1001;

CREATE TABLE public.portal_orders (
  id BIGSERIAL PRIMARY KEY,
  order_code TEXT UNIQUE NOT NULL DEFAULT ('ORD-' || LPAD(nextval('public.portal_order_seq')::TEXT, 4, '0')),
  customer_name TEXT NOT NULL,
  customer_email TEXT NOT NULL,
  customer_phone TEXT DEFAULT '',
  service_name TEXT NOT NULL,
  price NUMERIC(12, 2) NOT NULL DEFAULT 0,
  requires_docs BOOLEAN NOT NULL DEFAULT FALSE,
  needs_correction BOOLEAN NOT NULL DEFAULT FALSE,
  user_comments TEXT DEFAULT '',
  admin_comments TEXT DEFAULT '',
  user_docs JSONB NOT NULL DEFAULT '[]'::JSONB,
  corrected_docs JSONB NOT NULL DEFAULT '[]'::JSONB,
  payment_notice TEXT DEFAULT '',
  notice_sent_at TIMESTAMPTZ,
  status TEXT NOT NULL DEFAULT 'Pending' CHECK (status IN ('Pending', 'Completed', 'Cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. INTERNAL ADMIN MESSAGES
CREATE TABLE public.portal_admin_messages (
  id BIGSERIAL PRIMARY KEY,
  sender_name TEXT NOT NULL,
  sender_email TEXT NOT NULL,
  recipient_email TEXT NOT NULL, -- 'ALL' or specific admin email
  subject TEXT NOT NULL,
  message_body TEXT NOT NULL,
  read_by TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_portal_orders_email ON public.portal_orders (LOWER(customer_email));
CREATE INDEX idx_portal_orders_created_at ON public.portal_orders (created_at DESC);
CREATE INDEX idx_portal_admin_messages_created ON public.portal_admin_messages (created_at DESC);

-- Enable RLS with no public table policies (all access goes through SECURITY DEFINER RPCs)
ALTER TABLE public.portal_admins ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.portal_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.portal_services ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.portal_orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.portal_admin_messages ENABLE ROW LEVEL SECURITY;

-- SEED INITIAL SUPER ADMIN (Change password immediately after first login)
INSERT INTO public.portal_admins (name, email, phone, password_hash, is_super_admin, allowed_duties, status)
VALUES (
  'Super Admin',
  'epro1@yahoo.com',
  '',
  extensions.crypt('admin1234', extensions.gen_salt('bf')),
  TRUE,
  ARRAY['none', 'upload_only', 'correction'],
  'Active'
)
ON CONFLICT (email) DO NOTHING;

-- ==================== STORAGE BUCKET & POLICIES ====================

INSERT INTO storage.buckets (id, name, public)
VALUES ('portal-documents', 'portal-documents', TRUE)
ON CONFLICT (id) DO UPDATE SET public = TRUE;

DROP POLICY IF EXISTS "Public read portal-documents" ON storage.objects;
CREATE POLICY "Public read portal-documents"
  ON storage.objects FOR SELECT
  USING (bucket_id = 'portal-documents');

DROP POLICY IF EXISTS "Public upload portal-documents" ON storage.objects;
CREATE POLICY "Public upload portal-documents"
  ON storage.objects FOR INSERT
  WITH CHECK (bucket_id = 'portal-documents');

-- ==================== AUTH & PASSWORD RPCs ====================

CREATE OR REPLACE FUNCTION public.register_user(p_name TEXT, p_email TEXT, p_password TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_email, '')));
BEGIN
  IF TRIM(COALESCE(p_name, '')) = '' OR v_email = '' OR POSITION('@' IN v_email) = 0 OR LENGTH(COALESCE(p_password, '')) < 4 THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Please provide a valid name, email, and password (min 4 chars).');
  END IF;

  IF EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = v_email)
     OR EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = v_email) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'An account with this email already exists.');
  END IF;

  INSERT INTO portal_users (name, email, password_hash)
  VALUES (TRIM(p_name), v_email, crypt(p_password, gen_salt('bf')));

  RETURN jsonb_build_object('success', TRUE, 'message', 'Account registered successfully! You can now log in.');
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.login_user_or_admin(p_email TEXT, p_password TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_email, '')));
  v_pass TEXT := COALESCE(p_password, '');
  v_admin portal_admins%ROWTYPE;
  v_user portal_users%ROWTYPE;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = v_email;
  IF FOUND THEN
    IF v_admin.status = 'Suspended' THEN
      RETURN jsonb_build_object('success', FALSE, 'message', 'This administrator account is suspended.');
    END IF;
    IF v_admin.password_hash = crypt(v_pass, v_admin.password_hash) THEN
      RETURN jsonb_build_object(
        'success', TRUE,
        'role', 'admin',
        'email', v_admin.email,
        'adminName', v_admin.name,
        'isSuperAdmin', v_admin.is_super_admin,
        'allowedDuties', to_jsonb(v_admin.allowed_duties)
      );
    END IF;
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid email or password.');
  END IF;

  SELECT * INTO v_user FROM portal_users WHERE LOWER(email) = v_email;
  IF FOUND THEN
    IF v_user.status = 'Suspended' THEN
      RETURN jsonb_build_object('success', FALSE, 'message', 'Your account has been suspended. Contact the Super Admin.');
    END IF;
    IF v_user.password_hash = crypt(v_pass, v_user.password_hash) THEN
      RETURN jsonb_build_object(
        'success', TRUE,
        'role', 'user',
        'email', v_user.email,
        'name', v_user.name
      );
    END IF;
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid email or password.');
  END IF;

  RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid email or password.');
END;
$$;

CREATE OR REPLACE FUNCTION public.change_account_password(
  p_email TEXT, p_role TEXT, p_current_password TEXT, p_new_password TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_email, '')));
  v_hash TEXT;
BEGIN
  IF LENGTH(COALESCE(p_new_password, '')) < 4 THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'New password must be at least 4 characters.');
  END IF;

  IF p_role = 'admin' THEN
    SELECT password_hash INTO v_hash FROM portal_admins WHERE LOWER(email) = v_email AND status = 'Active';
    IF v_hash IS NULL OR v_hash <> crypt(COALESCE(p_current_password, ''), v_hash) THEN
      RETURN jsonb_build_object('success', FALSE, 'message', 'Current password is incorrect.');
    END IF;
    UPDATE portal_admins SET password_hash = crypt(p_new_password, gen_salt('bf')) WHERE LOWER(email) = v_email;
  ELSE
    SELECT password_hash INTO v_hash FROM portal_users WHERE LOWER(email) = v_email AND status = 'Active';
    IF v_hash IS NULL OR v_hash <> crypt(COALESCE(p_current_password, ''), v_hash) THEN
      RETURN jsonb_build_object('success', FALSE, 'message', 'Current password is incorrect.');
    END IF;
    UPDATE portal_users SET password_hash = crypt(p_new_password, gen_salt('bf')) WHERE LOWER(email) = v_email;
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Password updated successfully.');
END;
$$;

-- ==================== SERVICES, BOOKINGS & DASHBOARD RPCs ====================

CREATE OR REPLACE FUNCTION public.get_services(p_include_unapproved BOOLEAN DEFAULT FALSE)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  RETURN COALESCE((
    SELECT jsonb_agg(
      jsonb_build_object(
        'rowIndex', s.id,
        'name', s.name,
        'description', s.description,
        'price', s.price,
        'requiresDocs', s.requires_docs,
        'needsCorrection', s.needs_correction,
        'approvalStatus', s.approval_status,
        'addedBy', s.added_by,
        'addedByEmail', s.added_by_email,
        'addedByPhone', COALESCE(NULLIF(TRIM(s.added_by_phone), ''), a.phone, '')
      )
      ORDER BY s.id ASC
    )
    FROM portal_services s
    LEFT JOIN portal_admins a ON LOWER(a.email) = LOWER(s.added_by_email)
    WHERE p_include_unapproved OR s.approval_status = 'Approved'
  ), '[]'::JSONB);
END;
$$;

CREATE OR REPLACE FUNCTION public.submit_booking(
  p_name TEXT, p_email TEXT, p_phone TEXT, p_service TEXT, p_price NUMERIC,
  p_requires_docs BOOLEAN, p_needs_correction BOOLEAN, p_user_comments TEXT, p_files JSONB
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_email, '')));
  v_code TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = v_email AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Active customer account required.');
  END IF;

  INSERT INTO portal_orders (
    customer_name, customer_email, customer_phone, service_name, price,
    requires_docs, needs_correction, user_comments, user_docs
  )
  VALUES (
    TRIM(p_name), v_email, TRIM(COALESCE(p_phone, '')), p_service, GREATEST(0, COALESCE(p_price, 0)),
    COALESCE(p_requires_docs, FALSE), COALESCE(p_needs_correction, FALSE),
    COALESCE(p_user_comments, ''), COALESCE(p_files, '[]'::JSONB)
  )
  RETURNING order_code INTO v_code;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Booking confirmed! Order ID: ' || v_code);
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.get_user_dashboard_data(p_user_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_user_email, '')));
  v_orders JSONB;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = v_email AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'rowIndex', o.id,
      'orderId', o.order_code,
      'timestamp', TO_CHAR(o.created_at, 'YYYY-MM-DD HH24:MI'),
      'name', o.customer_name,
      'email', o.customer_email,
      'phone', o.customer_phone,
      'service', o.service_name,
      'price', o.price,
      'status', o.status,
      'requiresDocs', o.requires_docs,
      'needsCorrection', o.needs_correction,
      'userComments', o.user_comments,
      'adminComments', o.admin_comments,
      'userDocs', o.user_docs,
      'correctedDocs', o.corrected_docs,
      'paymentNotice', o.payment_notice,
      'noticeSentAt', CASE WHEN o.notice_sent_at IS NOT NULL THEN TO_CHAR(o.notice_sent_at, 'YYYY-MM-DD HH24:MI') ELSE '' END
    )
    ORDER BY o.created_at DESC
  ), '[]'::JSONB)
  INTO v_orders
  FROM portal_orders o
  WHERE LOWER(o.customer_email) = v_email;

  RETURN jsonb_build_object(
    'success', TRUE,
    'orders', v_orders,
    'services', public.get_services(FALSE)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.get_admins_for_user(p_user_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_user_email, ''))) AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  RETURN jsonb_build_object(
    'success', TRUE,
    'admins', COALESCE((
      SELECT jsonb_agg(
        jsonb_build_object(
          'name', name,
          'email', email,
          'phone', COALESCE(phone, ''),
          'isSuperAdmin', is_super_admin,
          'allowedDuties', to_jsonb(allowed_duties)
        )
        ORDER BY is_super_admin DESC, id ASC
      )
      FROM portal_admins
      WHERE status = 'Active'
    ), '[]'::JSONB)
  );
END;
$$;

CREATE OR REPLACE FUNCTION public.get_admin_dashboard_data(p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_admin_email, '')));
  v_admin portal_admins%ROWTYPE;
  v_orders JSONB;
  v_admins JSONB;
  v_users JSONB := '[]'::JSONB;
  v_msgs JSONB;
  v_unread INT := 0;
  v_pending_srv INT := 0;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = v_email AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Admin access denied.');
  END IF;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'rowIndex', o.id,
      'orderId', o.order_code,
      'timestamp', TO_CHAR(o.created_at, 'YYYY-MM-DD HH24:MI'),
      'name', o.customer_name,
      'email', o.customer_email,
      'phone', o.customer_phone,
      'service', o.service_name,
      'price', o.price,
      'status', o.status,
      'requiresDocs', o.requires_docs,
      'needsCorrection', o.needs_correction,
      'userComments', o.user_comments,
      'adminComments', o.admin_comments,
      'userDocs', o.user_docs,
      'correctedDocs', o.corrected_docs,
      'paymentNotice', o.payment_notice,
      'noticeSentAt', CASE WHEN o.notice_sent_at IS NOT NULL THEN TO_CHAR(o.notice_sent_at, 'YYYY-MM-DD HH24:MI') ELSE '' END,
      'dutyType', CASE
        WHEN NOT o.requires_docs THEN 'none'
        WHEN o.needs_correction THEN 'correction'
        ELSE 'upload_only'
      END,
      'dutyLabel', CASE
        WHEN NOT o.requires_docs THEN 'Service with No Docs'
        WHEN o.needs_correction THEN 'Service with Docs + Correction'
        ELSE 'Service with Docs (No Correction)'
      END,
      'canComplete', (
        v_admin.is_super_admin OR (
          CASE
            WHEN NOT o.requires_docs THEN 'none'
            WHEN o.needs_correction THEN 'correction'
            ELSE 'upload_only'
          END = ANY(v_admin.allowed_duties)
        )
      )
    )
    ORDER BY o.created_at DESC
  ), '[]'::JSONB)
  INTO v_orders
  FROM portal_orders o;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'rowIndex', a.id,
      'name', a.name,
      'email', a.email,
      'phone', COALESCE(a.phone, ''),
      'isSuperAdmin', a.is_super_admin,
      'allowedDuties', to_jsonb(a.allowed_duties),
      'status', a.status
    )
    ORDER BY a.is_super_admin DESC, a.id ASC
  ), '[]'::JSONB)
  INTO v_admins
  FROM portal_admins a;

  IF v_admin.is_super_admin THEN
    SELECT COALESCE(jsonb_agg(
      jsonb_build_object(
        'rowIndex', u.id,
        'name', u.name,
        'email', u.email,
        'createdAt', TO_CHAR(u.created_at, 'YYYY-MM-DD'),
        'orderCount', (SELECT COUNT(*) FROM portal_orders o WHERE LOWER(o.customer_email) = LOWER(u.email)),
        'status', u.status
      )
      ORDER BY u.created_at DESC
    ), '[]'::JSONB)
    INTO v_users
    FROM portal_users u;
  END IF;

  SELECT COALESCE(jsonb_agg(
    jsonb_build_object(
      'messageId', m.id::TEXT,
      'senderName', m.sender_name,
      'senderEmail', m.sender_email,
      'recipientName', CASE
        WHEN m.recipient_email = 'ALL' THEN 'All Admins'
        ELSE COALESCE((SELECT name FROM portal_admins WHERE LOWER(email) = LOWER(m.recipient_email) LIMIT 1), m.recipient_email)
      END,
      'recipientEmail', m.recipient_email,
      'subject', m.subject,
      'message', m.message_body,
      'timestamp', TO_CHAR(m.created_at, 'YYYY-MM-DD HH24:MI'),
      'isRead', (LOWER(m.sender_email) = v_email OR v_email = ANY(m.read_by)),
      'isFromMe', (LOWER(m.sender_email) = v_email),
      'isBroadcast', (m.recipient_email = 'ALL')
    )
    ORDER BY m.created_at DESC
  ), '[]'::JSONB)
  INTO v_msgs
  FROM portal_admin_messages m
  WHERE m.recipient_email = 'ALL'
     OR LOWER(m.recipient_email) = v_email
     OR LOWER(m.sender_email) = v_email;

  SELECT COUNT(*) INTO v_unread
  FROM portal_admin_messages m
  WHERE (m.recipient_email = 'ALL' OR LOWER(m.recipient_email) = v_email)
    AND LOWER(m.sender_email) <> v_email
    AND NOT (v_email = ANY(m.read_by));

  SELECT COUNT(*) INTO v_pending_srv FROM portal_services WHERE approval_status = 'Pending';

  RETURN jsonb_build_object(
    'success', TRUE,
    'role', 'admin',
    'isSuperAdmin', v_admin.is_super_admin,
    'allowedDuties', to_jsonb(v_admin.allowed_duties),
    'stats', jsonb_build_object(
      'totalOrders', (SELECT COUNT(*) FROM portal_orders),
      'pendingOrders', (SELECT COUNT(*) FROM portal_orders WHERE status = 'Pending'),
      'completedOrders', (SELECT COUNT(*) FROM portal_orders WHERE status = 'Completed'),
      'totalRevenue', COALESCE((SELECT SUM(price) FROM portal_orders WHERE status = 'Completed'), 0)
    ),
    'orders', v_orders,
    'services', public.get_services(TRUE),
    'pendingServicesCount', v_pending_srv,
    'admins', v_admins,
    'users', v_users,
    'adminMessages', v_msgs,
    'unreadAdminMessagesCount', v_unread
  );
END;
$$;

-- ==================== INTERNAL ADMIN MESSAGING RPCs ====================

CREATE OR REPLACE FUNCTION public.send_admin_message(
  p_sender_email TEXT, p_recipient_email TEXT, p_subject TEXT, p_message_body TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_sender portal_admins%ROWTYPE;
BEGIN
  SELECT * INTO v_sender FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_sender_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  IF TRIM(COALESCE(p_subject, '')) = '' OR TRIM(COALESCE(p_message_body, '')) = '' THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Subject and message are required.');
  END IF;

  INSERT INTO portal_admin_messages (sender_name, sender_email, recipient_email, subject, message_body, read_by)
  VALUES (v_sender.name, v_sender.email, TRIM(p_recipient_email), TRIM(p_subject), TRIM(p_message_body), ARRAY[LOWER(v_sender.email)]);

  RETURN jsonb_build_object('success', TRUE, 'message', 'Message sent successfully.');
END;
$$;

CREATE OR REPLACE FUNCTION public.mark_admin_messages_read(p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_admin_email, '')));
BEGIN
  UPDATE portal_admin_messages
  SET read_by = array_append(read_by, v_email)
  WHERE (recipient_email = 'ALL' OR LOWER(recipient_email) = v_email)
    AND NOT (v_email = ANY(read_by));
  RETURN jsonb_build_object('success', TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_admin_message(p_message_code TEXT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  DELETE FROM portal_admin_messages WHERE id::TEXT = TRIM(COALESCE(p_message_code, ''));
  RETURN jsonb_build_object('success', TRUE, 'message', 'Admin message deleted.');
END;
$$;

-- ==================== ORDER ACTION RPCs ====================

CREATE OR REPLACE FUNCTION public.send_customer_payment_notice(
  p_order_id BIGINT, p_notice_message TEXT, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
  v_order portal_orders%ROWTYPE;
  v_duty TEXT;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  SELECT * INTO v_order FROM portal_orders WHERE id = p_order_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Order not found.');
  END IF;

  v_duty := CASE WHEN NOT v_order.requires_docs THEN 'none' WHEN v_order.needs_correction THEN 'correction' ELSE 'upload_only' END;
  IF NOT (v_admin.is_super_admin OR v_duty = ANY(v_admin.allowed_duties)) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'This order is outside your assigned duties.');
  END IF;

  UPDATE portal_orders
  SET payment_notice = TRIM(p_notice_message), notice_sent_at = NOW()
  WHERE id = p_order_id;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Notification sent to customer.');
END;
$$;

CREATE OR REPLACE FUNCTION public.complete_order_with_docs(
  p_order_id BIGINT, p_corrected_files JSONB, p_admin_comments TEXT, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
  v_order portal_orders%ROWTYPE;
  v_duty TEXT;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  SELECT * INTO v_order FROM portal_orders WHERE id = p_order_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Order not found.');
  END IF;

  v_duty := CASE WHEN NOT v_order.requires_docs THEN 'none' WHEN v_order.needs_correction THEN 'correction' ELSE 'upload_only' END;
  IF NOT (v_admin.is_super_admin OR v_duty = ANY(v_admin.allowed_duties)) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'This order is outside your assigned duties.');
  END IF;

  UPDATE portal_orders
  SET
    corrected_docs = COALESCE(corrected_docs, '[]'::JSONB) || COALESCE(p_corrected_files, '[]'::JSONB),
    admin_comments = COALESCE(p_admin_comments, ''),
    status = 'Completed'
  WHERE id = p_order_id;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Order completed and updated.');
END;
$$;

CREATE OR REPLACE FUNCTION public.update_order_status(
  p_order_id BIGINT, p_new_status TEXT, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
  v_order portal_orders%ROWTYPE;
  v_duty TEXT;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  IF p_new_status NOT IN ('Pending', 'Completed', 'Cancelled') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid status.');
  END IF;

  SELECT * INTO v_order FROM portal_orders WHERE id = p_order_id;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Order not found.');
  END IF;

  v_duty := CASE WHEN NOT v_order.requires_docs THEN 'none' WHEN v_order.needs_correction THEN 'correction' ELSE 'upload_only' END;
  IF NOT (v_admin.is_super_admin OR v_duty = ANY(v_admin.allowed_duties)) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'This order is outside your assigned duties.');
  END IF;

  UPDATE portal_orders SET status = p_new_status WHERE id = p_order_id;
  RETURN jsonb_build_object('success', TRUE, 'message', 'Order status updated.');
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_completed_order_silently(p_order_id BIGINT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  DELETE FROM portal_orders WHERE id = p_order_id AND status = 'Completed';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Completed order not found.');
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Completed order removed.');
END;
$$;

-- ==================== SERVICE MANAGEMENT RPCs ====================

CREATE OR REPLACE FUNCTION public.add_service(
  p_name TEXT, p_description TEXT, p_price NUMERIC,
  p_requires_docs BOOLEAN, p_needs_correction BOOLEAN,
  p_admin_email TEXT, p_admin_phone TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
  v_status TEXT;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  v_status := CASE WHEN v_admin.is_super_admin THEN 'Approved' ELSE 'Pending' END;

  INSERT INTO portal_services (
    name, description, price, requires_docs, needs_correction,
    approval_status, added_by, added_by_email, added_by_phone
  )
  VALUES (
    TRIM(p_name), COALESCE(TRIM(p_description), ''), GREATEST(0, COALESCE(p_price, 0)),
    COALESCE(p_requires_docs, FALSE), COALESCE(p_needs_correction, FALSE),
    v_status, v_admin.name || ' (' || v_admin.email || ')', v_admin.email,
    COALESCE(NULLIF(TRIM(p_admin_phone), ''), v_admin.phone, '')
  );

  RETURN jsonb_build_object(
    'success', TRUE,
    'pendingApproval', (v_status = 'Pending'),
    'message', CASE
      WHEN v_status = 'Approved' THEN 'Service added and published.'
      ELSE 'Service saved as Pending Approval until approved by Super Admin.'
    END
  );
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.update_service_details(
  p_service_id BIGINT, p_name TEXT, p_description TEXT, p_price NUMERIC,
  p_requires_docs BOOLEAN, p_needs_correction BOOLEAN,
  p_admin_email TEXT, p_admin_phone TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  UPDATE portal_services
  SET
    name = TRIM(p_name),
    description = COALESCE(TRIM(p_description), ''),
    price = GREATEST(0, COALESCE(p_price, 0)),
    requires_docs = COALESCE(p_requires_docs, FALSE),
    needs_correction = COALESCE(p_needs_correction, FALSE),
    added_by_phone = COALESCE(TRIM(p_admin_phone), '')
  WHERE id = p_service_id;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Service not found.');
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Service details updated.');
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.approve_service(p_service_id BIGINT, p_decision TEXT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  IF p_decision NOT IN ('Approved', 'Pending', 'Rejected') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid approval decision.');
  END IF;

  UPDATE portal_services SET approval_status = p_decision WHERE id = p_service_id;
  RETURN jsonb_build_object('success', TRUE, 'message', 'Service status set to ' || p_decision || '.');
END;
$$;

CREATE OR REPLACE FUNCTION public.update_service_doc_settings(
  p_service_id BIGINT, p_requires_docs BOOLEAN, p_needs_correction BOOLEAN, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  IF v_admin.is_super_admin THEN
    UPDATE portal_services
    SET requires_docs = COALESCE(p_requires_docs, FALSE), needs_correction = COALESCE(p_needs_correction, FALSE)
    WHERE id = p_service_id;
  ELSE
    UPDATE portal_services
    SET requires_docs = COALESCE(p_requires_docs, FALSE), needs_correction = COALESCE(p_needs_correction, FALSE)
    WHERE id = p_service_id AND approval_status <> 'Approved' AND LOWER(added_by_email) = LOWER(v_admin.email);
    IF NOT FOUND THEN
      RETURN jsonb_build_object('success', FALSE, 'message', 'Only the Super Admin can edit approved or other admins'' services.');
    END IF;
  END IF;

  RETURN jsonb_build_object('success', TRUE);
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_service(p_service_id BIGINT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_admin portal_admins%ROWTYPE;
BEGIN
  SELECT * INTO v_admin FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND status = 'Active';
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Unauthorized.');
  END IF;

  IF v_admin.is_super_admin THEN
    DELETE FROM portal_services WHERE id = p_service_id;
  ELSE
    DELETE FROM portal_services
    WHERE id = p_service_id AND approval_status <> 'Approved' AND LOWER(added_by_email) = LOWER(v_admin.email);
  END IF;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Service not found or cannot be deleted.');
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Service deleted.');
END;
$$;

-- ==================== SUPER ADMIN: USER MANAGEMENT RPCs ====================

CREATE OR REPLACE FUNCTION public.admin_add_user(p_name TEXT, p_email TEXT, p_password TEXT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  RETURN public.register_user(p_name, p_email, p_password);
END;
$$;

CREATE OR REPLACE FUNCTION public.toggle_user_status(p_user_id BIGINT, p_new_status TEXT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  IF p_new_status NOT IN ('Active', 'Suspended') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid status.');
  END IF;
  UPDATE portal_users SET status = p_new_status WHERE id = p_user_id;
  RETURN jsonb_build_object('success', TRUE, 'message', 'User status updated to ' || p_new_status || '.');
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_reset_user_password(p_user_id BIGINT, p_new_password TEXT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  IF LENGTH(COALESCE(p_new_password, '')) < 4 THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Password must be at least 4 characters.');
  END IF;
  UPDATE portal_users SET password_hash = crypt(p_new_password, gen_salt('bf')) WHERE id = p_user_id;
  RETURN jsonb_build_object('success', TRUE, 'message', 'User password reset successfully.');
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_user_account(p_user_id BIGINT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  DELETE FROM portal_users WHERE id = p_user_id;
  RETURN jsonb_build_object('success', TRUE, 'message', 'User account deleted.');
END;
$$;

-- ==================== SUPER ADMIN: ADMIN MANAGEMENT RPCs ====================

CREATE OR REPLACE FUNCTION public.add_admin(
  p_name TEXT, p_email TEXT, p_password TEXT, p_duties TEXT[],
  p_admin_email TEXT, p_phone TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_email, '')));
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  IF TRIM(COALESCE(p_name, '')) = '' OR v_email = '' OR LENGTH(COALESCE(p_password, '')) < 4 THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Name, valid email, and password (min 4 characters) are required.');
  END IF;

  IF EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = v_email)
     OR EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = v_email) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'This email is already registered in the system.');
  END IF;

  INSERT INTO portal_admins (name, email, phone, password_hash, is_super_admin, allowed_duties, status)
  VALUES (
    TRIM(p_name), v_email, COALESCE(TRIM(p_phone), ''),
    crypt(p_password, gen_salt('bf')), FALSE, COALESCE(p_duties, ARRAY['none']), 'Active'
  );

  RETURN jsonb_build_object('success', TRUE, 'message', 'Administrator registered successfully.');
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.update_admin_details(
  p_target_admin_id BIGINT, p_new_name TEXT, p_new_email TEXT,
  p_new_duties TEXT[], p_admin_email TEXT, p_new_phone TEXT DEFAULT ''
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_email TEXT := LOWER(TRIM(COALESCE(p_new_email, '')));
  v_old_email TEXT;
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  IF TRIM(COALESCE(p_new_name, '')) = '' OR v_email = '' THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Name and email are required.');
  END IF;

  IF EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = v_email AND id <> p_target_admin_id)
     OR EXISTS (SELECT 1 FROM portal_users WHERE LOWER(email) = v_email) THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'This email is already used by another account.');
  END IF;

  SELECT email INTO v_old_email FROM portal_admins WHERE id = p_target_admin_id AND is_super_admin = FALSE;
  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Target administrator not found or protected.');
  END IF;

  UPDATE portal_admins
  SET
    name = TRIM(p_new_name),
    email = v_email,
    phone = COALESCE(TRIM(p_new_phone), ''),
    allowed_duties = COALESCE(p_new_duties, ARRAY[]::TEXT[])
  WHERE id = p_target_admin_id AND is_super_admin = FALSE;

  IF LOWER(v_old_email) <> v_email THEN
    UPDATE portal_services SET added_by_email = v_email WHERE LOWER(added_by_email) = LOWER(v_old_email);
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Administrator details updated.');
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.update_admin_duties(
  p_target_admin_id BIGINT, p_new_duties TEXT[], p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  UPDATE portal_admins
  SET allowed_duties = COALESCE(p_new_duties, ARRAY[]::TEXT[])
  WHERE id = p_target_admin_id AND is_super_admin = FALSE;

  IF NOT FOUND THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Target administrator not found or protected.');
  END IF;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Admin order duties updated.');
EXCEPTION WHEN OTHERS THEN
  RETURN jsonb_build_object('success', FALSE, 'message', 'Database error: ' || SQLERRM);
END;
$$;

CREATE OR REPLACE FUNCTION public.toggle_admin_status(
  p_target_admin_id BIGINT, p_new_status TEXT, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  IF p_new_status NOT IN ('Active', 'Suspended') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Invalid status.');
  END IF;

  UPDATE portal_admins SET status = p_new_status WHERE id = p_target_admin_id AND is_super_admin = FALSE;
  RETURN jsonb_build_object('success', TRUE, 'message', 'Admin status set to ' || p_new_status || '.');
END;
$$;

CREATE OR REPLACE FUNCTION public.admin_reset_other_admin_password(
  p_target_admin_id BIGINT, p_new_password TEXT, p_admin_email TEXT
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, extensions
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;
  IF LENGTH(COALESCE(p_new_password, '')) < 4 THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Password must be at least 4 characters.');
  END IF;

  UPDATE portal_admins SET password_hash = crypt(p_new_password, gen_salt('bf'))
  WHERE id = p_target_admin_id AND is_super_admin = FALSE;

  RETURN jsonb_build_object('success', TRUE, 'message', 'Administrator password updated.');
END;
$$;

CREATE OR REPLACE FUNCTION public.delete_admin(p_target_admin_id BIGINT, p_admin_email TEXT)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM portal_admins WHERE LOWER(email) = LOWER(TRIM(COALESCE(p_admin_email, ''))) AND is_super_admin = TRUE AND status = 'Active') THEN
    RETURN jsonb_build_object('success', FALSE, 'message', 'Super Admin privileges required.');
  END IF;

  DELETE FROM portal_admins WHERE id = p_target_admin_id AND is_super_admin = FALSE;
  RETURN jsonb_build_object('success', TRUE, 'message', 'Administrator deleted.');
END;
$$;

-- ==================== GRANT RPC ACCESS & RELOAD CACHE ====================

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO anon, authenticated;
NOTIFY pgrst, 'reload schema';
