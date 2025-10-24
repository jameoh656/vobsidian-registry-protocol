;; vobsidian-registry-protocol

;; Decentralized registry for tracking and managing unique collectible items with access controls

(define-constant CONTRACT_DEPLOYER tx-sender)
(define-constant ERR_ITEM_NOT_LOCATED (err u301))
(define-constant ERR_ITEM_DUPLICATE (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_DIMENSIONS_INVALID (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_SOURCE_INVALID (err u306))
(define-constant ERR_ACTION_BLOCKED (err u307))
(define-constant ERR_NO_ACCESS (err u308))
(define-constant ERR_AUTH_FAILED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_BOOKMARK_EXISTS (err u311))
(define-constant ERR_BOOKMARK_ABSENT (err u312))

(define-data-var item-sequence-tracker uint u0)

(define-map collection-registry-vault
  { item-id: uint }
  {
    item-label: (string-ascii 64),
    controller-address: principal,
    mass-value: uint,
    registration-height: uint,
    origin-sector: (string-ascii 32),
    metadata-description: (string-ascii 128),
    classification-markers: (list 10 (string-ascii 32))
  }
)

(define-map user-bookmark-vault
  { user-address: principal, item-id: uint }
  {
    bookmark-initialized: uint,
    bookmark-updated: uint
  }
)

(define-map authorization-control-vault
  { item-id: uint, accessor-address: principal }
  { 
    access-enabled: bool,
    grantor-address: principal,
    grant-height: uint
  }
)

(define-read-only (retrieve-item-mass (item-id uint))
  (default-to u0 
    (get mass-value 
      (map-get? collection-registry-vault { item-id: item-id })
    )
  )
)

(define-private (is-item-registered? (item-id uint))
  (is-some (map-get? collection-registry-vault { item-id: item-id }))
)

(define-private (validate-controller-rights? (item-id uint) (caller-address principal))
  (match (map-get? collection-registry-vault { item-id: item-id })
    item-data (is-eq (get controller-address item-data) caller-address)
    false
  )
)

(define-private (is-valid-address? (target-address principal))
  (not (is-eq target-address 'ST000000000000000000002AMW42H))
)

(define-private (check-access-permission? (item-id uint) (requester-address principal))
  (match (map-get? authorization-control-vault { item-id: item-id, accessor-address: requester-address })
    access-data (get access-enabled access-data)
    false
  )
)

(define-private (is-bookmarked? (item-id uint) (user-address principal))
  (is-some (map-get? user-bookmark-vault { user-address: user-address, item-id: item-id }))
)

(define-private (validate-classification-marker (marker-text (string-ascii 32)))
  (and 
    (> (len marker-text) u0)
    (< (len marker-text) u33)
  )
)

(define-private (validate-all-markers (marker-set (list 10 (string-ascii 32))))
  (and
    (> (len marker-set) u0)
    (<= (len marker-set) u10)
    (is-eq (len (filter validate-classification-marker marker-set)) (len marker-set))
  )
)

(define-read-only (get-bookmark-status (item-id uint))
  (ok (is-bookmarked? item-id tx-sender))
)

(define-read-only (verify-access-rights (item-id uint) (requester-address principal))
  (ok (check-access-permission? item-id requester-address))
)

(define-public (register-new-item (label (string-ascii 64)) (mass uint) (sector (string-ascii 32)) 
                                   (description (string-ascii 128)) (markers (list 10 (string-ascii 32))))
  (let
    (
      (new-item-id (+ (var-get item-sequence-tracker) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> mass u0) ERR_DIMENSIONS_INVALID)
    (asserts! (< mass u1000000000) ERR_DIMENSIONS_INVALID)
    (asserts! (> (len sector) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len sector) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len description) u129) ERR_LABEL_INVALID)
    (asserts! (validate-all-markers markers) ERR_LABEL_INVALID)

    (map-insert collection-registry-vault
      { item-id: new-item-id }
      {
        item-label: label,
        controller-address: tx-sender,
        mass-value: mass,
        registration-height: block-height,
        origin-sector: sector,
        metadata-description: description,
        classification-markers: markers
      }
    )

    (map-insert authorization-control-vault
      { item-id: new-item-id, accessor-address: tx-sender }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (var-set item-sequence-tracker new-item-id)
    (ok new-item-id)
  )
)

(define-public (add-item-bookmark (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (check-access-permission? item-id tx-sender) ERR_NO_ACCESS)
    (asserts! (not (is-bookmarked? item-id tx-sender)) ERR_BOOKMARK_EXISTS)

    (map-insert user-bookmark-vault
      { user-address: tx-sender, item-id: item-id }
      {
        bookmark-initialized: block-height,
        bookmark-updated: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-item-bookmark (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (is-bookmarked? item-id tx-sender) ERR_BOOKMARK_ABSENT)

    (map-delete user-bookmark-vault { user-address: tx-sender, item-id: item-id })
    (ok true)
  )
)

(define-public (grant-access-permission (item-id uint) (target-address principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (validate-controller-rights? item-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_AUTH_FAILED)

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: target-address }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-access-permission (item-id uint) (target-address principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
      (access-data (unwrap! (map-get? authorization-control-vault { item-id: item-id, accessor-address: target-address }) ERR_PERMISSION_DENIED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (validate-controller-rights? item-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq target-address tx-sender)) ERR_AUTH_FAILED)

    (map-delete authorization-control-vault { item-id: item-id, accessor-address: target-address })
    (if (is-bookmarked? item-id target-address)
      (map-delete user-bookmark-vault { user-address: target-address, item-id: item-id })
      true
    )
    (ok true)
  )
)

(define-public (transfer-controller-role (item-id uint) (new-controller principal))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (validate-controller-rights? item-id tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq new-controller tx-sender)) ERR_AUTH_FAILED)
    (asserts! (is-valid-address? new-controller) ERR_PRINCIPAL_INVALID)

    (map-set collection-registry-vault
      { item-id: item-id }
      (merge item-data { controller-address: new-controller })
    )

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: new-controller }
      {
        access-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (update-item-metadata (item-id uint) (new-label (string-ascii 64)) (new-mass uint) 
                                      (new-sector (string-ascii 32)) (new-description (string-ascii 128)) 
                                      (new-markers (list 10 (string-ascii 32))))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (is-eq (get controller-address item-data) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-label) u65) ERR_LABEL_INVALID)
    (asserts! (> new-mass u0) ERR_DIMENSIONS_INVALID)
    (asserts! (< new-mass u1000000000) ERR_DIMENSIONS_INVALID)
    (asserts! (> (len new-sector) u0) ERR_SOURCE_INVALID)
    (asserts! (< (len new-sector) u33) ERR_SOURCE_INVALID)
    (asserts! (> (len new-description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-description) u129) ERR_LABEL_INVALID)
    (asserts! (validate-all-markers new-markers) ERR_LABEL_INVALID)

    (map-set collection-registry-vault
      { item-id: item-id }
      (merge item-data { 
        item-label: new-label, 
        mass-value: new-mass, 
        origin-sector: new-sector, 
        metadata-description: new-description, 
        classification-markers: new-markers 
      })
    )
    (ok true)
  )
)

(define-public (deregister-item (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (is-eq (get controller-address item-data) tx-sender) ERR_PERMISSION_DENIED)

    (map-delete collection-registry-vault { item-id: item-id })
    (ok true)
  )
)

(define-public (validate-authentication-token (item-id uint) (auth-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
      (access-data (unwrap! (map-get? authorization-control-vault { item-id: item-id, accessor-address: tx-sender }) ERR_NO_ACCESS))
      (verification-hash (+ item-id block-height (get mass-value item-data)))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (check-access-permission? item-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len operation-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-type) u33) ERR_LABEL_INVALID)
    (asserts! (> auth-code u0) ERR_AUTH_FAILED)

    (asserts! (is-eq (mod verification-hash u1000) (mod auth-code u1000)) ERR_AUTH_FAILED)

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: tx-sender }
      (merge access-data { grant-height: block-height })
    )

    (ok verification-hash)
  )
)

(define-public (create-audit-trail (item-id uint) (action-type (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (check-access-permission? item-id tx-sender) ERR_NO_ACCESS)
    (asserts! (> (len action-type) u0) ERR_LABEL_INVALID)
    (asserts! (< (len action-type) u33) ERR_LABEL_INVALID)
    (asserts! (> (len audit-notes) u0) ERR_LABEL_INVALID)
    (asserts! (< (len audit-notes) u97) ERR_LABEL_INVALID)

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: tx-sender }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (verify-item-integrity (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
      (controller-access (map-get? authorization-control-vault { item-id: item-id, accessor-address: (get controller-address item-data) }))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (validate-controller-rights? item-id tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some controller-access) ERR_NO_ACCESS)
    (asserts! (and (> (len (get item-label item-data)) u0) (< (len (get item-label item-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-value item-data) u0) (< (get mass-value item-data) u1000000000)) ERR_DIMENSIONS_INVALID)
    (asserts! (and (> (len (get origin-sector item-data)) u0) (< (len (get origin-sector item-data)) u33)) ERR_SOURCE_INVALID)
    (asserts! (and (> (len (get metadata-description item-data)) u0) (< (len (get metadata-description item-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (validate-all-markers (get classification-markers item-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)

(define-public (execute-emergency-override (item-id uint) (new-controller principal) (justification (string-ascii 64)))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_PERMISSION_DENIED)
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (is-valid-address? new-controller) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_LABEL_INVALID)
    (asserts! (< (len justification) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-controller (get controller-address item-data))) ERR_AUTH_FAILED)

    (map-set collection-registry-vault
      { item-id: item-id }
      (merge item-data { controller-address: new-controller })
    )

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: new-controller }
      {
        access-enabled: true,
        grantor-address: CONTRACT_DEPLOYER,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (clear-all-access-grants (item-id uint))
  (let
    (
      (item-data (unwrap! (map-get? collection-registry-vault { item-id: item-id }) ERR_ITEM_NOT_LOCATED))
    )
    (asserts! (is-item-registered? item-id) ERR_ITEM_NOT_LOCATED)
    (asserts! (validate-controller-rights? item-id tx-sender) ERR_PERMISSION_DENIED)

    (map-set authorization-control-vault
      { item-id: item-id, accessor-address: tx-sender }
      { 
        access-enabled: true,
        grantor-address: tx-sender,
        grant-height: block-height
      }
    )
    (ok true)
  )
)

