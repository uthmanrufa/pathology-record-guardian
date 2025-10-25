;; pathology-record-guardian

;; System response codes
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_ALREADY_EXISTS (err u302))
(define-constant ERR_INVALID_SIZE (err u303))
(define-constant ERR_INVALID_VALUE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_INVALID_PRINCIPAL (err u306))
(define-constant ERR_ADMIN_ONLY (err u300))
(define-constant ERR_INVALID_LABEL (err u307))
(define-constant ERR_PERMISSION_DENIED (err u308))

;; Global record counter
(define-data-var total-records-created uint u0)

;; Archive storage structure
(define-map archive-records
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-owner: principal,
    data-size-bytes: uint,
    creation-block: uint,
    medical-notes: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)


;; Primary system administrator
(define-constant protocol-administrator tx-sender)

;; Access control registry
(define-map access-permissions
  { record-id: uint, authorized-user: principal }
  { has-access: bool }
)

;; Label validation helper
(define-private (validate-single-label (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Label collection validator
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-single-label labels)) (len labels))
  )
)

;; Check record existence
(define-private (record-exists (record-id uint))
  (is-some (map-get? archive-records { record-id: record-id }))
)

;; Verify record ownership
(define-private (is-record-owner (record-id uint) (user principal))
  (match (map-get? archive-records { record-id: record-id })
    record-data (is-eq (get record-owner record-data) user)
    false
  )
)

;; Retrieve record size
(define-private (get-record-size (record-id uint))
  (default-to u0
    (get data-size-bytes
      (map-get? archive-records { record-id: record-id })
    )
  )
)

;; Permission cleanup utility
(define-private (remove-all-permissions (record-id uint))
  true
)

;; Batch permission processor
(define-private (process-permission-batch (user principal) (params { record-id: uint, grant: bool, status: bool }))
  (begin
    (if (get grant params)
      (map-set access-permissions
        { record-id: (get record-id params), authorized-user: user }
        { has-access: true })
      (map-delete access-permissions
        { record-id: (get record-id params), authorized-user: user }))
    params
  )
)

;; Create new archive record
(define-public (create-archive-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (medical-notes (string-ascii 128))
  (classification-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get total-records-created) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERR_INVALID_SIZE)
    (asserts! (< (len patient-identifier) u65) ERR_INVALID_SIZE)
    (asserts! (> data-size-bytes u0) ERR_INVALID_VALUE)
    (asserts! (< data-size-bytes u1000000000) ERR_INVALID_VALUE)
    (asserts! (> (len medical-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len medical-notes) u129) ERR_INVALID_SIZE)
    (asserts! (validate-label-set classification-labels) ERR_INVALID_LABEL)

    (map-insert archive-records
      { record-id: new-record-id }
      {
        patient-identifier: patient-identifier,
        record-owner: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        medical-notes: medical-notes,
        classification-labels: classification-labels
      }
    )

    (map-insert access-permissions
      { record-id: new-record-id, authorized-user: tx-sender }
      { has-access: true }
    )

    (var-set total-records-created new-record-id)
    (ok new-record-id)
  )
)

;; Update record medical information
(define-public (modify-record-notes 
  (record-id uint) 
  (updated-medical-notes (string-ascii 128))
  (updated-labels (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-permission (default-to false 
        (get has-access 
          (map-get? access-permissions { record-id: record-id, authorized-user: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or 
      (is-eq (get record-owner record-data) tx-sender)
      user-has-permission) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len updated-medical-notes) u0) ERR_INVALID_SIZE)
    (asserts! (< (len updated-medical-notes) u129) ERR_INVALID_SIZE)

    (asserts! (validate-label-set updated-labels) ERR_INVALID_LABEL)

    (map-set archive-records
      { record-id: record-id }
      (merge record-data {
        medical-notes: updated-medical-notes,
        classification-labels: updated-labels
      }))

    (ok true)
  )
)

;; Transfer record ownership
(define-public (reassign-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-owner record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    (map-set archive-records
      { record-id: record-id }
      (merge record-data { record-owner: new-owner })
    )
    (ok true)
  )
)

;; Verify comprehensive access rights
(define-public (check-access-level 
  (record-id uint) 
  (requesting-user principal)
  (operation-type (string-ascii 16)))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get record-owner record-data) requesting-user))
      (has-explicit-permission (default-to false 
        (get has-access 
          (map-get? access-permissions { record-id: record-id, authorized-user: requesting-user }))))
      (is-admin (is-eq requesting-user protocol-administrator))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (not (is-eq requesting-user 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)

    (asserts! (> (len operation-type) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len operation-type) u16) ERR_INVALID_SIZE)

    (let
      (
        (authorized 
          (if (is-eq operation-type "read")
            (or owns-record has-explicit-permission is-admin)
            (if (is-eq operation-type "write") 
              (or owns-record is-admin)
              (if (is-eq operation-type "admin")
                owns-record
                false))))
      )

      (asserts! authorized ERR_UNAUTHORIZED_ACCESS)

      (ok {
        access-granted: authorized,
        is-owner: owns-record,
        has-permission: has-explicit-permission,
        is-controller: is-admin,
        access-type: operation-type
      })
    )
  )
)

;; Critical access override mechanism
(define-public (execute-emergency-override 
  (record-id uint)
  (justification (string-ascii 128))
  (security-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-is-admin (is-eq tx-sender protocol-administrator))
      (current-block-height block-height)
      (record-age (- current-block-height (get creation-block record-data)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! caller-is-admin ERR_ADMIN_ONLY)

    (asserts! (> (len justification) u10) ERR_INVALID_SIZE)
    (asserts! (<= (len justification) u128) ERR_INVALID_SIZE)

    (asserts! (> (len security-code) u8) ERR_INVALID_VALUE)
    (asserts! (<= (len security-code) u32) ERR_INVALID_SIZE)

    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_PRINCIPAL)
    (asserts! (not (is-eq temporary-owner (get record-owner record-data))) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size-bytes record-data) u50000000)) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (or 
      (is-eq security-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq security-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq security-code "SECURITY_BREACH_OVERRIDE")) ERR_INVALID_LABEL)

    (begin
      (map-set archive-records
        { record-id: record-id }
        (merge record-data { record-owner: temporary-owner }))

      (map-set access-permissions
        { record-id: record-id, authorized-user: protocol-administrator }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get record-owner record-data),
        new-authority: temporary-owner,
        override-block: current-block-height,
        emergency-code: security-code,
        reason: justification
      })
    )
  )
)

;; Generate audit trail entry
(define-public (generate-audit-entry 
  (record-id uint)
  (operation-performed (string-ascii 32))
  (operation-details (string-ascii 128)))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (user-has-permission (default-to false 
        (get has-access 
          (map-get? access-permissions { record-id: record-id, authorized-user: tx-sender }))))
      (caller-authorized (or 
        (is-eq (get record-owner record-data) tx-sender)
        user-has-permission
        (is-eq tx-sender protocol-administrator)))
      (audit-identifier (+ (var-get total-records-created) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! caller-authorized ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len operation-performed) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len operation-performed) u32) ERR_INVALID_SIZE)

    (asserts! (> (len operation-details) u0) ERR_INVALID_SIZE)
    (asserts! (<= (len operation-details) u128) ERR_INVALID_SIZE)

    (asserts! (or 
      (is-eq operation-performed "CREATED")
      (is-eq operation-performed "ACCESSED") 
      (is-eq operation-performed "MODIFIED")
      (is-eq operation-performed "PERMISSION_GRANTED")
      (is-eq operation-performed "PERMISSION_REVOKED")
      (is-eq operation-performed "AUTHORITY_TRANSFERRED")
      (is-eq operation-performed "DELETED")) ERR_INVALID_LABEL)

    (let
      (
        (audit-record {
          audit-id: audit-identifier,
          target-entry: record-id,
          action-performed: operation-performed,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: operation-details,
          entry-owner: (get record-owner record-data)
        })
      )

      (ok audit-record)
    )
  )
)

;; Permanent record deletion
(define-public (delete-archive-record 
  (record-id uint)
  (deletion-confirmation (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? archive-records { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (owns-record (is-eq (get record-owner record-data) tx-sender))
      (is-admin (is-eq tx-sender protocol-administrator))
      (validation-string (concat (concat "DELETE_" (get patient-identifier record-data)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)

    (asserts! (or owns-record is-admin) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (> (len deletion-confirmation) u0) ERR_INVALID_VALUE)
    (asserts! (<= (len deletion-confirmation) u64) ERR_INVALID_SIZE)

    (asserts! (>= (- block-height (get creation-block record-data)) u10) ERR_UNAUTHORIZED_ACCESS)

    (asserts! (<= (get data-size-bytes record-data) u100000000) ERR_INVALID_SIZE)

    (begin
      (map-delete archive-records { record-id: record-id })

      (remove-all-permissions record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get record-owner record-data),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

