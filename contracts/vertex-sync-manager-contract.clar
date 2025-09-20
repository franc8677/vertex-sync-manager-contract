;; vertex-sync-manager

;; =========================================
;; Security Access Control and Authorization Framework
;; =========================================

;; Registry administrator principal identification constant
(define-constant REGISTRY-OWNER tx-sender)

;; System protocol response constants for error handling
(define-constant ERR-MESH-NODE-INVALID-SIZE (err u304))
(define-constant ERR-ACCESS-FORBIDDEN (err u305))
(define-constant ERR-INVALID-RECIPIENT (err u306))
(define-constant ERR-ADMIN-ONLY-FUNCTION (err u307))
(define-constant ERR-VIEW-ACCESS-DENIED (err u308))
(define-constant ERR-MESH-NODE-NOT-FOUND (err u301))
(define-constant ERR-NODE-ALREADY-REGISTERED (err u302))
(define-constant ERR-INVALID-NODE-LABEL (err u303))

;; Global counter for tracking total registered mesh nodes
(define-data-var total-registered-nodes uint u0)

;; =========================================
;; Data Structure Definitions and Storage Maps
;; =========================================

;; Primary mesh node registry storage mapping
(define-map mesh-node-registry
  { node-id: uint }
  {
    label: (string-ascii 64),
    creator: principal,
    size-metric: uint,
    registration-block: uint,
    description: (string-ascii 128),
    tag-list: (list 10 (string-ascii 32))
  }
)

;; Access control mapping for node visibility permissions
(define-map access-control-matrix
  { node-id: uint, accessor: principal }
  { has-access: bool }
)

;; =========================================
;; Private Validation and Utility Functions
;; =========================================

;; Check if a mesh node exists in the registry
(define-private (node-exists-in-registry? (node-id uint))
  (is-some (map-get? mesh-node-registry { node-id: node-id }))
)

;; Verify if caller is the original creator of a mesh node
(define-private (verify-node-creator? (node-id uint) (creator principal))
  (match (map-get? mesh-node-registry { node-id: node-id })
    node-data (is-eq (get creator node-data) creator)
    false
  )
)

;; Extract size metric from node registry entry
(define-private (get-node-size-metric (node-id uint))
  (default-to u0 
    (get size-metric 
      (map-get? mesh-node-registry { node-id: node-id })
    )
  )
)

;; Validate tag list conforms to protocol requirements
(define-private (verify-tag-list-format? (tag-list (list 10 (string-ascii 32))))
  (and
    (> (len tag-list) u0)
    (<= (len tag-list) u10)
    (is-eq (len (filter validate-single-tag? tag-list)) (len tag-list))
  )
)

;; Text field validation helper with length constraints
(define-private (validate-text-boundaries (text-input (string-ascii 64)) (min-length uint) (max-length uint))
  (and 
    (>= (len text-input) min-length)
    (<= (len text-input) max-length)
  )
)

;; Increment registry counter and return previous value
(define-private (increment-node-counter)
  (let ((current-count (var-get total-registered-nodes)))
    (var-set total-registered-nodes (+ current-count u1))
    (ok current-count)
  )
)

;; Single tag validation function for tag list processing
(define-private (validate-single-tag? (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; =========================================
;; Public Interface Functions
;; =========================================

;; Register new mesh node in the quantum registry system
(define-public (register-mesh-node (label (string-ascii 64)) (size-metric uint) (description (string-ascii 128)) (tag-list (list 10 (string-ascii 32))))
  (let
    (
      (next-node-id (+ (var-get total-registered-nodes) u1))
    )
    ;; Protocol validation sequence
    (asserts! (and (> (len label) u0) (< (len label) u65)) ERR-INVALID-NODE-LABEL)
    (asserts! (and (> size-metric u0) (< size-metric u1000000000)) ERR-MESH-NODE-INVALID-SIZE)
    (asserts! (and (> (len description) u0) (< (len description) u129)) ERR-INVALID-NODE-LABEL)
    (asserts! (verify-tag-list-format? tag-list) ERR-INVALID-NODE-LABEL)

    ;; Insert mesh node into registry
    (map-insert mesh-node-registry
      { node-id: next-node-id }
      {
        label: label,
        creator: tx-sender,
        size-metric: size-metric,
        registration-block: block-height,
        description: description,
        tag-list: tag-list
      }
    )

    ;; Establish default access permissions for creator
    (map-insert access-control-matrix
      { node-id: next-node-id, accessor: tx-sender }
      { has-access: true }
    )

    ;; Update global node counter
    (var-set total-registered-nodes next-node-id)
    (ok next-node-id)
  )
)

;; Fetch description data for specified mesh node
(define-public (fetch-node-description (node-id uint))
  (let
    (
      (node-data (unwrap! (map-get? mesh-node-registry { node-id: node-id }) ERR-MESH-NODE-NOT-FOUND))
    )
    (ok (get description node-data))
  )
)

;; Validate accessor permissions for mesh node viewing
(define-public (check-access-permissions (node-id uint) (accessor principal))
  (let
    (
      (permission-record (map-get? access-control-matrix { node-id: node-id, accessor: accessor }))
    )
    (ok (is-some permission-record))
  )
)

;; Calculate total number of tags assigned to mesh node
(define-public (calculate-node-tag-count (node-id uint))
  (let
    (
      (node-data (unwrap! (map-get? mesh-node-registry { node-id: node-id }) ERR-MESH-NODE-NOT-FOUND))
    )
    (ok (len (get tag-list node-data)))
  )
)

;; Validate label format against protocol specifications
(define-public (validate-label-format (label (string-ascii 64)))
  (ok (and (> (len label) u0) (<= (len label) u64)))
)

;; Transfer mesh node ownership to new creator principal
(define-public (transfer-node-ownership (node-id uint) (new-creator principal))
  (let
    (
      (node-data (unwrap! (map-get? mesh-node-registry { node-id: node-id }) ERR-MESH-NODE-NOT-FOUND))
    )
    (asserts! (node-exists-in-registry? node-id) ERR-MESH-NODE-NOT-FOUND)
    (asserts! (is-eq (get creator node-data) tx-sender) ERR-ACCESS-FORBIDDEN)

    ;; Execute ownership transfer operation
    (map-set mesh-node-registry
      { node-id: node-id }
      (merge node-data { creator: new-creator })
    )
    (ok true)
  )
)

;; Update mesh node registry entry with new metadata
(define-public (update-node-metadata (node-id uint) (new-label (string-ascii 64)) (new-size-metric uint) (new-description (string-ascii 128)) (new-tag-list (list 10 (string-ascii 32))))
  (let
    (
      (node-data (unwrap! (map-get? mesh-node-registry { node-id: node-id }) ERR-MESH-NODE-NOT-FOUND))
    )
    ;; Authorization and validation checks
    (asserts! (node-exists-in-registry? node-id) ERR-MESH-NODE-NOT-FOUND)
    (asserts! (is-eq (get creator node-data) tx-sender) ERR-ACCESS-FORBIDDEN)
    (asserts! (and (> (len new-label) u0) (< (len new-label) u65)) ERR-INVALID-NODE-LABEL)
    (asserts! (and (> new-size-metric u0) (< new-size-metric u1000000000)) ERR-MESH-NODE-INVALID-SIZE)
    (asserts! (and (> (len new-description) u0) (< (len new-description) u129)) ERR-INVALID-NODE-LABEL)
    (asserts! (verify-tag-list-format? new-tag-list) ERR-INVALID-NODE-LABEL)

    ;; Execute metadata update operation
    (map-set mesh-node-registry
      { node-id: node-id }
      (merge node-data { 
        label: new-label, 
        size-metric: new-size-metric, 
        description: new-description, 
        tag-list: new-tag-list 
      })
    )
    (ok true)
  )
)

;; Remove mesh node from quantum registry permanently
(define-public (delete-mesh-node (node-id uint))
  (let
    (
      (node-data (unwrap! (map-get? mesh-node-registry { node-id: node-id }) ERR-MESH-NODE-NOT-FOUND))
    )
    (asserts! (node-exists-in-registry? node-id) ERR-MESH-NODE-NOT-FOUND)
    (asserts! (is-eq (get creator node-data) tx-sender) ERR-ACCESS-FORBIDDEN)

    ;; Execute permanent node deletion
    (map-delete mesh-node-registry { node-id: node-id })
    (ok true)
  )
)

