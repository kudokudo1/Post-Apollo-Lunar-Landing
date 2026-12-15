/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/*
 *  Copyright © 2017 Gabriel Ivascu <gabrielivascu@gnome.org>
 *
 *  This file is part of Epiphany.
 *
 *  Epiphany is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  Epiphany is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with Epiphany.  If not, see <http://www.gnu.org/licenses/>.
 */

#pragma once

#include <glib-object.h>
#include <jsc/jsc.h>
#include <libsecret/secret.h>

#include "ephy-password-record.h"

G_BEGIN_DECLS

const SecretSchema *ephy_password_manager_get_password_schema (void);

#define ID_KEY                    "id"
#define ORIGIN_KEY                "uri" /* TODO: Rename to "origin". Requires migration. */
#define TARGET_ORIGIN_KEY         "target_origin"
#define USERNAME_FIELD_KEY        "form_username"
#define PASSWORD_FIELD_KEY        "form_password"
#define USERNAME_KEY              "username"
#define SERVER_TIME_MODIFIED_KEY  "server_time_modified"

#define EPHY_FORM_PASSWORD_SCHEMA ephy_password_manager_get_password_schema ()

#define EPHY_TYPE_PASSWORD_MANAGER (ephy_password_manager_get_type ())

G_DECLARE_FINAL_TYPE (EphyPasswordManager, ephy_password_manager, EPHY, PASSWORD_MANAGER, GObject)

typedef void (*EphyPasswordManagerQueryCallback) (GList **records, gpointer user_data);

typedef struct {
  char *origin;
  char *target_origin;
  char *username;
  char *password;
  char *usernameField;
  char *passwordField;
  gboolean isNew;
} EphyPasswordRequestData;

void                 ephy_password_request_data_free                (EphyPasswordRequestData *request_data);

EphyPasswordManager *ephy_password_manager_new                      (void);
/* Security Lab: remote password mutation requires an acknowledged sync contract. */
gboolean             pa_password_manager_sync_is_available          (void);
/* Restricted-lab acknowledged remote insert; not a network sync entry point. */
void                 pa_password_manager_sync_add_async             (EphyPasswordManager *self,
                                                                      EphyPasswordRecord *record,
                                                                      GAsyncReadyCallback callback,
                                                                      gpointer user_data);
gboolean             pa_password_manager_sync_add_finish            (EphyPasswordManager *self,
                                                                      GAsyncResult *result,
                                                                      GError **error);
/* A remote tombstone is not sufficient: require the reviewed local record. */
void                 pa_password_manager_sync_remove_async (EphyPasswordManager *self,
                                                            EphyPasswordRecord *reviewed,
                                                            GAsyncReadyCallback callback,
                                                            gpointer user_data);
gboolean             pa_password_manager_sync_remove_finish (EphyPasswordManager *self,
                                                             GAsyncResult *result,
                                                             GError **error);
/* Restricted shared storage-key transition and explicit recovery. No live sync or UI wiring. */
void                 pa_password_manager_rekey_async (EphyPasswordManager *self,
                                                      EphyPasswordRecord *reviewed,
                                                      EphyPasswordRecord *replacement,
                                                      GAsyncReadyCallback callback,
                                                      gpointer user_data);
void                 pa_password_manager_rekey_recover_async (EphyPasswordManager *self,
                                                              GAsyncReadyCallback callback,
                                                              gpointer user_data);
gboolean             pa_password_manager_rekey_finish (EphyPasswordManager *self,
                                                        GAsyncResult *result,
                                                        GError **error);
GList               *ephy_password_manager_get_usernames_for_origin (EphyPasswordManager *self,
                                                                     const char          *origin);
void                 ephy_password_manager_save                     (EphyPasswordManager *self,
                                                                     const char          *origin,
                                                                     const char          *target_origin,
                                                                     const char          *username,
                                                                     const char          *new_username,
                                                                     const char          *password,
                                                                     const char          *username_field,
                                                                     const char          *password_field,
                                                                     gboolean             is_new);
/* Update a password in place, refusing a change of storage key. */
void                 pa_password_manager_update (EphyPasswordManager *self,
                                                  const char *id,
                                                  const char *origin,
                                                  const char *target_origin,
                                                  const char *username,
                                                  const char *new_username,
                                                  const char *password,
                                                  const char *username_field,
                                                  const char *password_field,
                                                  GAsyncReadyCallback callback,
                                                  gpointer user_data);
gboolean             pa_password_manager_update_finish (EphyPasswordManager *self,
                                                         GAsyncResult *result,
                                                         GError **error);
/* Acknowledged new browser login; existing records are never replaced. */
void                 pa_password_manager_save_new (EphyPasswordManager *self,
                                                    const char *origin,
                                                    const char *target_origin,
                                                    const char *username,
                                                    const char *password,
                                                    const char *username_field,
                                                    const char *password_field,
                                                    GAsyncReadyCallback callback,
                                                    gpointer user_data);
gboolean             pa_password_manager_save_new_finish (EphyPasswordManager *self,
                                                           GAsyncResult *result,
                                                           GError **error);
void                 ephy_password_manager_query                    (EphyPasswordManager              *self,
                                                                     const char                       *id,
                                                                     const char                       *origin,
                                                                     const char                       *target_origin,
                                                                     const char                       *username,
                                                                     const char                       *username_field,
                                                                     const char                       *password_field,
                                                                     gboolean                          allow_retry_without_fields,
                                                                     EphyPasswordManagerQueryCallback  callback,
                                                                     gpointer                          user_data);
gboolean             ephy_password_manager_find                     (EphyPasswordManager              *self,
                                                                     const char                       *origin,
                                                                     const char                       *target_origin,
                                                                     const char                       *username,
                                                                     const char                       *username_field,
                                                                     const char                       *password_field);
void                 ephy_password_manager_forget                    (EphyPasswordManager *self,
                                                                      const char          *id,
                                                                      GCancellable        *cancellable,
                                                                      GAsyncReadyCallback  callback,
                                                                      gpointer             user_data);
gboolean             ephy_password_manager_forget_finish             (EphyPasswordManager  *self,
                                                                      GAsyncResult         *result,
                                                                      GError              **error);
void                 ephy_password_manager_forget_all                (EphyPasswordManager *self,
                                                                      GCancellable *cancellable,
                                                                      GAsyncReadyCallback callback,
                                                                      gpointer user_data);
gboolean             ephy_password_manager_forget_all_finish         (EphyPasswordManager *self,
                                                                      GAsyncResult *result,
                                                                      GError **error);

/* PA P5c.11a: cooperating creation reservation shared with migration.
 * A successful reservation must be released on refusal, or transferred
 * exactly once to create_reserved. Not a vault-wide mutation lock. */
gboolean             pa_password_manager_reserve_creation (GTask *owner, GError **error);
void                 pa_password_manager_release_creation (GTask *owner);
void                 pa_password_manager_create_reserved (EphyPasswordManager *self,
                                                           const char *website,
                                                           const char *username,
                                                           const char *password,
                                                           GTask *reservation,
                                                           GAsyncReadyCallback callback,
                                                           gpointer user_data);

/* PA P3e: acknowledged manual creation. */
void                 pa_password_manager_create (EphyPasswordManager *self,
                                                  const char *website,
                                                  const char *username,
                                                  const char *password,
                                                  GAsyncReadyCallback callback,
                                                  gpointer user_data);
gboolean             pa_password_manager_create_finish (EphyPasswordManager *self,
                                                         GAsyncResult *result,
                                                         GError **error);

G_END_DECLS
