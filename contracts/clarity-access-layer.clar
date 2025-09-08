;; cognitive-persistence-layer
;; Implements temporal boundaries and cryptographic verification patterns

;; System Error Constants
(define-constant ERR_UNAUTHORIZED_ACCESS (err u100))
(define-constant ERR_INVALID_DATA_STRUCTURE (err u101))
(define-constant ERR_REPOSITORY_NOT_FOUND (err u102))
(define-constant ERR_REPOSITORY_EXISTS (err u103))
(define-constant ERR_INVALID_METADATA (err u104))
(define-constant ERR_INSUFFICIENT_PRIVILEGES (err u105))
(define-constant ERR_TIME_LIMIT_EXCEEDED (err u106))
(define-constant ERR_UNKNOWN_PERMISSION_LEVEL (err u107))
(define-constant ERR_INVALID_CLASSIFICATION (err u108))
(define-constant CONTRACT_OWNER tx-sender)

;; Access Permission Levels
(define-constant PERMISSION_READ "read")
(define-constant PERMISSION_WRITE "write")
(define-constant PERMISSION_ADMIN "admin")

;; Global Repository Counter
(define-data-var next-repository-id uint u0)

;; Core data storage maps
(define-map data-repositories
    { repository-id: uint }
    {
        title: (string-ascii 50),
        owner: principal,
        hash-signature: (string-ascii 64),
        description: (string-ascii 200),
        created-at: uint,
        modified-at: uint,
        category: (string-ascii 20),
        tags: (list 5 (string-ascii 30))
    }
)

(define-map access-permissions
    { repository-id: uint, user: principal }
    {
        permission-type: (string-ascii 10),
        granted-at: uint,
        expires-at: uint,
        can-modify-data: bool
    }
)

;; Alternative storage matrix for specialized queries
(define-map indexed-repositories
    { repository-id: uint }
    {
        title: (string-ascii 50),
        owner: principal,
        hash-signature: (string-ascii 64),
        description: (string-ascii 200),
        created-at: uint,
        modified-at: uint,
        category: (string-ascii 20),
        tags: (list 5 (string-ascii 30))
    }
)

;; Input validation functions
(define-private (is-valid-title (title (string-ascii 50)))
    (and
        (> (len title) u0)
        (<= (len title) u50)
    )
)

(define-private (is-valid-hash (hash (string-ascii 64)))
    (and
        (is-eq (len hash) u64)
        (> (len hash) u0)
    )
)

(define-private (is-valid-description (desc (string-ascii 200)))
    (and
        (>= (len desc) u1)
        (<= (len desc) u200)
    )
)

(define-private (is-valid-category (cat (string-ascii 20)))
    (and
        (>= (len cat) u1)
        (<= (len cat) u20)
    )
)

(define-private (is-valid-permission (perm (string-ascii 10)))
    (or
        (is-eq perm PERMISSION_READ)
        (is-eq perm PERMISSION_WRITE)
        (is-eq perm PERMISSION_ADMIN)
    )
)

(define-private (is-valid-duration (duration uint))
    (and
        (> duration u0)
        (<= duration u52560)
    )
)

(define-private (is-valid-tag (tag (string-ascii 30)))
    (and
        (> (len tag) u0)
        (<= (len tag) u30)
    )
)

(define-private (are-valid-tags (tags (list 5 (string-ascii 30))))
    (and
        (>= (len tags) u1)
        (<= (len tags) u5)
        (is-eq (len (filter is-valid-tag tags)) (len tags))
    )
)

(define-private (is-valid-user (user principal))
    (not (is-eq user tx-sender))
)

(define-private (is-repository-owner (repo-id uint) (user principal))
    (match (map-get? data-repositories { repository-id: repo-id })
        repo-data (is-eq (get owner repo-data) user)
        false
    )
)

(define-private (repository-exists (repo-id uint))
    (is-some (map-get? data-repositories { repository-id: repo-id }))
)

(define-private (is-valid-modification-flag (flag bool))
    (or (is-eq flag true) (is-eq flag false))
)

;; Primary repository creation function
(define-public (create-repository 
    (title (string-ascii 50))
    (hash-signature (string-ascii 64))
    (description (string-ascii 200))
    (category (string-ascii 20))
    (tags (list 5 (string-ascii 30)))
)
    (let
        (
            (repo-id (+ (var-get next-repository-id) u1))
            (timestamp block-height)
        )
        ;; Validate all input parameters
        (asserts! (is-valid-title title) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-hash hash-signature) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-description description) ERR_INVALID_METADATA)
        (asserts! (is-valid-category category) ERR_INVALID_CLASSIFICATION)
        (asserts! (are-valid-tags tags) ERR_INVALID_METADATA)

        ;; Store repository data
        (map-set data-repositories
            { repository-id: repo-id }
            {
                title: title,
                owner: tx-sender,
                hash-signature: hash-signature,
                description: description,
                created-at: timestamp,
                modified-at: timestamp,
                category: category,
                tags: tags
            }
        )

        ;; Update global counter
        (var-set next-repository-id repo-id)
        (ok repo-id)
    )
)

;; Repository update function
(define-public (update-repository
    (repo-id uint)
    (new-title (string-ascii 50))
    (new-hash (string-ascii 64))
    (new-description (string-ascii 200))
    (new-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (repo-data (unwrap! (map-get? data-repositories { repository-id: repo-id }) ERR_REPOSITORY_NOT_FOUND))
        )
        ;; Check ownership
        (asserts! (is-repository-owner repo-id tx-sender) ERR_UNAUTHORIZED_ACCESS)

        ;; Validate new data
        (asserts! (is-valid-title new-title) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-hash new-hash) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-description new-description) ERR_INVALID_METADATA)
        (asserts! (are-valid-tags new-tags) ERR_INVALID_METADATA)

        ;; Update repository
        (map-set data-repositories
            { repository-id: repo-id }
            (merge repo-data {
                title: new-title,
                hash-signature: new-hash,
                description: new-description,
                modified-at: block-height,
                tags: new-tags
            })
        )
        (ok true)
    )
)

;; Grant access permissions to users
(define-public (grant-access-permission
    (repo-id uint)
    (target-user principal)
    (permission-level (string-ascii 10))
    (duration uint)
    (modification-enabled bool)
)
    (let
        (
            (current-time block-height)
            (expiry-time (+ current-time duration))
        )
        ;; Validate parameters
        (asserts! (repository-exists repo-id) ERR_REPOSITORY_NOT_FOUND)
        (asserts! (is-repository-owner repo-id tx-sender) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (is-valid-user target-user) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-permission permission-level) ERR_UNKNOWN_PERMISSION_LEVEL)
        (asserts! (is-valid-duration duration) ERR_TIME_LIMIT_EXCEEDED)
        (asserts! (is-valid-modification-flag modification-enabled) ERR_INVALID_DATA_STRUCTURE)

        ;; Set permission
        (map-set access-permissions
            { repository-id: repo-id, user: target-user }
            {
                permission-type: permission-level,
                granted-at: current-time,
                expires-at: expiry-time,
                can-modify-data: modification-enabled
            }
        )
        (ok true)
    )
)

;; Enhanced repository creation with dual storage
(define-public (create-enhanced-repository
    (title (string-ascii 50))
    (hash-signature (string-ascii 64))
    (description (string-ascii 200))
    (category (string-ascii 20))
    (tags (list 5 (string-ascii 30)))
)
    (let
        (
            (repo-id (+ (var-get next-repository-id) u1))
            (timestamp block-height)
            (creator tx-sender)
        )
        ;; Validate inputs step by step
        (asserts! (is-valid-title title) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-hash hash-signature) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-description description) ERR_INVALID_METADATA)
        (asserts! (is-valid-category category) ERR_INVALID_CLASSIFICATION)
        (asserts! (are-valid-tags tags) ERR_INVALID_METADATA)

        ;; Store in indexed repository map for enhanced queries
        (map-set indexed-repositories
            { repository-id: repo-id }
            {
                title: title,
                owner: creator,
                hash-signature: hash-signature,
                description: description,
                created-at: timestamp,
                modified-at: timestamp,
                category: category,
                tags: tags
            }
        )

        ;; Increment counter and return
        (var-set next-repository-id repo-id)
        (ok repo-id)
    )
)

;; Optimized update function with streamlined validation
(define-public (fast-update-repository
    (repo-id uint)
    (new-title (string-ascii 50))
    (new-hash (string-ascii 64))
    (new-description (string-ascii 200))
    (new-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (repo-data (unwrap! (map-get? data-repositories { repository-id: repo-id }) ERR_REPOSITORY_NOT_FOUND))
        )
        ;; Check authorization
        (asserts! (is-repository-owner repo-id tx-sender) ERR_UNAUTHORIZED_ACCESS)

        ;; Create updated record
        (let
            (
                (updated-record (merge repo-data {
                    title: new-title,
                    hash-signature: new-hash,
                    description: new-description,
                    tags: new-tags
                }))
            )
            ;; Apply update
            (map-set data-repositories { repository-id: repo-id } updated-record)
            (ok true)
        )
    )
)

;; Secure repository update with enhanced validation
(define-public (secure-repository-update
    (repo-id uint)
    (new-title (string-ascii 50))
    (new-hash (string-ascii 64))
    (new-description (string-ascii 200))
    (new-tags (list 5 (string-ascii 30)))
)
    (let
        (
            (repo-data (unwrap! (map-get? data-repositories { repository-id: repo-id }) ERR_REPOSITORY_NOT_FOUND))
            (current-owner (get owner repo-data))
        )
        ;; Multi-layer security validation
        (asserts! (is-eq current-owner tx-sender) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (is-repository-owner repo-id tx-sender) ERR_UNAUTHORIZED_ACCESS)

        ;; Comprehensive data validation
        (asserts! (is-valid-title new-title) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-hash new-hash) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-description new-description) ERR_INVALID_METADATA)
        (asserts! (are-valid-tags new-tags) ERR_INVALID_METADATA)

        ;; Apply secure update with timestamp
        (map-set data-repositories
            { repository-id: repo-id }
            (merge repo-data {
                title: new-title,
                hash-signature: new-hash,
                description: new-description,
                modified-at: block-height,
                tags: new-tags
            })
        )
        (ok true)
    )
)

;; Enhanced permission granting with extended verification
(define-public (establish-user-access
    (repo-id uint)
    (target-user principal)
    (permission-level (string-ascii 10))
    (duration uint)
    (modification-enabled bool)
)
    (let
        (
            (current-time block-height)
            (expiry-time (+ current-time duration))
            (repo-exists (repository-exists repo-id))
        )
        ;; Comprehensive validation sequence
        (asserts! repo-exists ERR_REPOSITORY_NOT_FOUND)
        (asserts! (is-repository-owner repo-id tx-sender) ERR_UNAUTHORIZED_ACCESS)
        (asserts! (is-valid-user target-user) ERR_INVALID_DATA_STRUCTURE)
        (asserts! (is-valid-permission permission-level) ERR_UNKNOWN_PERMISSION_LEVEL)
        (asserts! (is-valid-duration duration) ERR_TIME_LIMIT_EXCEEDED)
        (asserts! (is-valid-modification-flag modification-enabled) ERR_INVALID_DATA_STRUCTURE)

        ;; Establish access pathway
        (map-set access-permissions
            { repository-id: repo-id, user: target-user }
            {
                permission-type: permission-level,
                granted-at: current-time,
                expires-at: expiry-time,
                can-modify-data: modification-enabled
            }
        )
        (ok true)
    )
)

