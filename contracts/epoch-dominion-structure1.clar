;; epoch-dominion-structure
;; Manages digital asset records with access control and tracking capabilities

;; Primary administrative authority
(define-constant PROTOCOL_CONTROLLER tx-sender)

;; Error code definitions for operation failures
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_DUPLICATE (err u302))
(define-constant ERR_INVALID_LABEL (err u303))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u304))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_COORDINATE_INVALID (err u306))
(define-constant ERR_TRANSACTION_BLOCKED (err u307))
(define-constant ERR_PERMISSION_ABSENT (err u308))
(define-constant ERR_VALIDATION_FAILED (err u309))
(define-constant ERR_PRINCIPAL_INVALID (err u310))
(define-constant ERR_MONITOR_DUPLICATE (err u311))
(define-constant ERR_MONITOR_NOT_FOUND (err u312))

;; Global counter for unique record identification
(define-data-var record-sequence uint u0)

;; Registry for asset records with comprehensive metadata
(define-map asset-registry
  { record-id: uint }
  {
    asset-label: (string-ascii 64),
    custodian-principal: principal,
    magnitude-metric: uint,
    timestamp-created: uint,
    coordinate-data: (string-ascii 32),
    descriptor-text: (string-ascii 128),
    classification-labels: (list 10 (string-ascii 32))
  }
)

;; Permission management structure for access control
(define-map permission-registry
  { record-id: uint, authorized-principal: principal }
  { 
    permission-status: bool,
    issuer-principal: principal,
    issued-at-block: uint
  }
)

;; Monitoring subscriptions for asset tracking
(define-map monitoring-registry
  { monitor-principal: principal, tracked-record: uint }
  {
    monitoring-initiated: uint,
    monitoring-updated: uint
  }
)

;; Validates individual classification label format
(define-private (validate-label-format (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates complete set of classification labels
(define-private (validate-label-set (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter validate-label-format labels)) (len labels))
  )
)

;; Verifies record existence in registry
(define-private (record-exists? (id uint))
  (is-some (map-get? asset-registry { record-id: id }))
)

;; Confirms principal matches record custodian
(define-private (is-custodian? (id uint) (principal-addr principal))
  (match (map-get? asset-registry { record-id: id })
    record-data (is-eq (get custodian-principal record-data) principal-addr)
    false
  )
)

;; Validates principal address format
(define-private (is-valid-principal? (principal-addr principal))
  (not (is-eq principal-addr 'ST000000000000000000002AMW42H))
)

;; Checks if principal has active permission
(define-private (has-permission? (id uint) (principal-addr principal))
  (match (map-get? permission-registry { record-id: id, authorized-principal: principal-addr })
    permission-data (get permission-status permission-data)
    false
  )
)

;; Checks if monitoring subscription exists
(define-private (is-monitoring? (id uint) (principal-addr principal))
  (is-some (map-get? monitoring-registry { monitor-principal: principal-addr, tracked-record: id }))
)

;; Public read function to query permission status
(define-read-only (query-permission-status (id uint) (principal-addr principal))
  (ok (has-permission? id principal-addr))
)

;; Creates new asset record with full metadata
(define-public (register-new-asset (label (string-ascii 64)) (magnitude uint) (coordinates (string-ascii 32)) 
                                   (description (string-ascii 128)) (labels (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get record-sequence) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label) u65) ERR_INVALID_LABEL)
    (asserts! (> magnitude u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< magnitude u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len coordinates) u0) ERR_COORDINATE_INVALID)
    (asserts! (< (len coordinates) u33) ERR_COORDINATE_INVALID)
    (asserts! (> (len description) u0) ERR_INVALID_LABEL)
    (asserts! (< (len description) u129) ERR_INVALID_LABEL)
    (asserts! (validate-label-set labels) ERR_INVALID_LABEL)

    (map-insert asset-registry
      { record-id: next-id }
      {
        asset-label: label,
        custodian-principal: tx-sender,
        magnitude-metric: magnitude,
        timestamp-created: block-height,
        coordinate-data: coordinates,
        descriptor-text: description,
        classification-labels: labels
      }
    )
    (map-insert permission-registry
      { record-id: next-id, authorized-principal: tx-sender }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        issued-at-block: block-height
      }
    )
    (var-set record-sequence next-id)
    (ok next-id)
  )
)

;; Updates existing asset record metadata
(define-public (update-asset-metadata (id uint) (new-label (string-ascii 64)) (new-magnitude uint) 
                                      (new-coordinates (string-ascii 32)) (new-description (string-ascii 128)) 
                                      (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get custodian-principal record-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (> (len new-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-label) u65) ERR_INVALID_LABEL)
    (asserts! (> new-magnitude u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-magnitude u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-coordinates) u0) ERR_COORDINATE_INVALID)
    (asserts! (< (len new-coordinates) u33) ERR_COORDINATE_INVALID)
    (asserts! (> (len new-description) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-description) u129) ERR_INVALID_LABEL)
    (asserts! (validate-label-set new-labels) ERR_INVALID_LABEL)

    (map-set asset-registry
      { record-id: id }
      (merge record-data { 
        asset-label: new-label, 
        magnitude-metric: new-magnitude, 
        coordinate-data: new-coordinates, 
        descriptor-text: new-description, 
        classification-labels: new-labels 
      })
    )
    (ok true)
  )
)

;; Transfers custodianship to new principal
(define-public (transfer-custodianship (id uint) (new-custodian principal))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? id tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_VALIDATION_FAILED)
    (asserts! (is-valid-principal? new-custodian) ERR_PRINCIPAL_INVALID)

    (map-set asset-registry
      { record-id: id }
      (merge record-data { custodian-principal: new-custodian })
    )
    (map-set permission-registry
      { record-id: id, authorized-principal: new-custodian }
      {
        permission-status: true,
        issuer-principal: tx-sender,
        issued-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Grants access permission to specified principal
(define-public (grant-access-permission (id uint) (recipient principal))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? id tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq recipient tx-sender)) ERR_VALIDATION_FAILED)

    (map-set permission-registry
      { record-id: id, authorized-principal: recipient }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        issued-at-block: block-height
      }
    )
    (ok true)
  )
)

;; Revokes access permission from specified principal
(define-public (revoke-access-permission (id uint) (target principal))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-registry { record-id: id, authorized-principal: target }) ERR_UNAUTHORIZED_ACCESS))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? id tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (not (is-eq target tx-sender)) ERR_VALIDATION_FAILED)

    (map-delete permission-registry { record-id: id, authorized-principal: target })
    (if (is-monitoring? id target)
      (map-delete monitoring-registry { monitor-principal: target, tracked-record: id })
      true
    )
    (ok true)
  )
)

;; Establishes monitoring subscription for asset
(define-public (establish-monitoring (id uint))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? id tx-sender) ERR_PERMISSION_ABSENT)
    (asserts! (not (is-monitoring? id tx-sender)) ERR_MONITOR_DUPLICATE)

    (map-insert monitoring-registry
      { monitor-principal: tx-sender, tracked-record: id }
      {
        monitoring-initiated: block-height,
        monitoring-updated: block-height
      }
    )
    (ok true)
  )
)

;; Performs comprehensive asset validation
(define-public (validate-asset-integrity (id uint))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
      (custodian-permission (map-get? permission-registry { record-id: id, authorized-principal: (get custodian-principal record-data) }))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-custodian? id tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (is-some custodian-permission) ERR_PERMISSION_ABSENT)
    (asserts! (and (> (len (get asset-label record-data)) u0) (< (len (get asset-label record-data)) u65)) ERR_INVALID_LABEL)
    (asserts! (and (> (get magnitude-metric record-data) u0) (< (get magnitude-metric record-data) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get coordinate-data record-data)) u0) (< (len (get coordinate-data record-data)) u33)) ERR_COORDINATE_INVALID)
    (asserts! (and (> (len (get descriptor-text record-data)) u0) (< (len (get descriptor-text record-data)) u129)) ERR_INVALID_LABEL)
    (asserts! (validate-label-set (get classification-labels record-data)) ERR_INVALID_LABEL)
    (ok true)
  )
)

;; Executes challenge-response authentication protocol
(define-public (execute-challenge-protocol (id uint) (challenge-value uint) (protocol-identifier (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
      (permission-data (unwrap! (map-get? permission-registry { record-id: id, authorized-principal: tx-sender }) ERR_PERMISSION_ABSENT))
      (computed-response (+ id block-height (get magnitude-metric record-data)))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? id tx-sender) ERR_PERMISSION_ABSENT)
    (asserts! (> (len protocol-identifier) u0) ERR_INVALID_LABEL)
    (asserts! (< (len protocol-identifier) u33) ERR_INVALID_LABEL)
    (asserts! (> challenge-value u0) ERR_VALIDATION_FAILED)
    (asserts! (is-eq (mod computed-response u1000) (mod challenge-value u1000)) ERR_VALIDATION_FAILED)

    (map-set permission-registry
      { record-id: id, authorized-principal: tx-sender }
      (merge permission-data { issued-at-block: block-height })
    )
    (ok computed-response)
  )
)

;; Records activity log entry for asset
(define-public (log-asset-activity (id uint) (activity-category (string-ascii 32)) (activity-description (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (has-permission? id tx-sender) ERR_PERMISSION_ABSENT)
    (asserts! (> (len activity-category) u0) ERR_INVALID_LABEL)
    (asserts! (< (len activity-category) u33) ERR_INVALID_LABEL)
    (asserts! (> (len activity-description) u0) ERR_INVALID_LABEL)
    (asserts! (< (len activity-description) u97) ERR_INVALID_LABEL)

    (map-set permission-registry
      { record-id: id, authorized-principal: tx-sender }
      { 
        permission-status: true,
        issuer-principal: tx-sender,
        issued-at-block: block-height
      }
    )
    (ok block-height)
  )
)

;; Administrative function to forcibly change custodianship
(define-public (admin-transfer-custodianship (id uint) (new-custodian principal) (reason-text (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? asset-registry { record-id: id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender PROTOCOL_CONTROLLER) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (record-exists? id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-valid-principal? new-custodian) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len reason-text) u0) ERR_INVALID_LABEL)
    (asserts! (< (len reason-text) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq new-custodian (get custodian-principal record-data))) ERR_VALIDATION_FAILED)

    (map-set asset-registry
      { record-id: id }
      (merge record-data { custodian-principal: new-custodian })
    )
    (map-set permission-registry
      { record-id: id, authorized-principal: new-custodian }
      {
        permission-status: true,
        issuer-principal: PROTOCOL_CONTROLLER,
        issued-at-block: block-height
      }
    )
    (ok true)
  )
)

