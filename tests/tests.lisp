(in-package #:cl-rfc8628/tests)

(defvar *assertions* 0
  "The number of assertions checked in the current run.")

(defun check (value control &rest arguments)
  "Count one assertion and fail with CONTROL unless VALUE is true."
  (incf *assertions*)
  (unless value
    (error (apply #'format nil control arguments))))

;;;; -- Test Store --

(defvar *saved-credentials* nil
  "The credentials the test credential source last saved.")

(defclass test-credential-source (credential-source)
  ((pathname
    :initarg       :pathname
    :reader        test-credential-source-pathname
    :documentation "The path this source reports for its credentials."))
  (:documentation "A credential source that keeps its credentials in *saved-credentials*."))

(defmethod credential-source-pathname ((source test-credential-source))
  "Return the path SOURCE was created with."
  (test-credential-source-pathname source))

(defmethod credential-source-save
    ((source test-credential-source) (credentials oauth-credentials))
  "Store CREDENTIALS in *saved-credentials*."
  (setf *saved-credentials* credentials))

(defmethod credential-source-load ((source test-credential-source))
  "Return the credentials in *saved-credentials*."
  *saved-credentials*)

(defmethod credential-source-label ((source test-credential-source))
  "Return the label of the test credential source."
  "the test credential source")

(defclass test-credential-manager (credential-manager)
  ((source
    :initarg       :source
    :reader        test-credential-manager-source
    :documentation "The primary credential source."))
  (:documentation "A credential manager with one test credential source."))

(defmethod credential-manager-primary-source ((manager test-credential-manager))
  "Return the source MANAGER was created with."
  (test-credential-manager-source manager))

(defun test-manager ()
  "Return a test credential manager with a fresh test credential source."
  (make-instance
   'test-credential-manager
   :source (make-instance
            'test-credential-source
            :pathname #P"/tmp/cl-rfc8628-tests/auth.sexp")))


;;;; -- Wire Helpers --

(defun base64url (source)
  "Return SOURCE in unpadded base64url."
  (string-right-trim
   "."
   (cl-base64:string-to-base64-string source :uri t)))

(defun jwt (payload)
  "Return an unsigned JWT carrying PAYLOAD claims."
  (format nil "~A.~A.~A"
          (base64url (json-encode (json-object "alg" "none")))
          (base64url (json-encode payload))
          (base64url "signature")))

(defun url-suffix-p (url suffix)
  "Return true when URL ends with SUFFIX."
  (let ((mismatch (mismatch suffix url :from-end t)))
    (or (null mismatch) (zerop mismatch))))

(defun request-named (requests suffix)
  "Return the first of REQUESTS whose URL ends with SUFFIX."
  (find-if (lambda (request)
             (url-suffix-p (getf request :url) suffix))
           requests))

(defun token-response (&key (subject "user-1"))
  "Return a JSON token response whose tokens name SUBJECT."
  (json-encode
   (json-object
    "access_token" (jwt (json-object "sub" subject))
    "refresh_token" "refresh-test"
    "expires_in" 900
    "id_token" (jwt (json-object "sub" subject)))))

(defun request-code-response (&key (user-code "USER-CODE"))
  "Return a JSON device authorization response carrying USER-CODE."
  (json-encode
   (json-object
    "device_code" "device-code-1"
    "user_code" user-code
    "verification_uri" "https://issuer.test/activate"
    "verification_uri_complete"
    (format nil "https://issuer.test/activate?user_code=~A" user-code)
    "expires_in" 600
    "interval" 2)))

(defun client-create (&key request-function
                           (sleep-function #'identity)
                           (clock-function (constantly 0))
                           (browser-function (constantly t))
                           (poll-timeout cl-rfc8628::*device-authentication-timeout*))
  "Return a test RFC 8628 client that uses the given transport and host functions."
  (make-instance
   'rfc8628-device-authentication-client
   :issuer           "https://issuer.test"
   :client-id        "test-client"
   :device-code-path "/oauth2/device/code"
   :token-path       "/oauth2/token"
   :scope            "openid offline_access"
   :request-function request-function
   :poll-function    #'rfc8628-device-authentication-poll-for-tokens
   :sleep-function   sleep-function
   :clock-function   clock-function
   :browser-function browser-function
   :poll-timeout     poll-timeout))

(defun expect-failure (thunk stage &key status code)
  "Require THUNK to fail at STAGE with optional STATUS and CODE."
  (handler-case
      (progn
        (funcall thunk)
        (check nil "expected a device authentication failure at ~S" stage))
    (device-authentication-error (condition)
      (check (eq (device-authentication-error-stage condition) stage)
             "failure stage ~S is not ~S"
             (device-authentication-error-stage condition) stage)
      (when status
        (check (eql (device-authentication-error-status condition) status)
               "failure status is not ~S" status))
      (when code
        (check (equal (device-authentication-error-code condition) code)
               "failure code is not ~S" code)))))


;;;; -- Complete Flow --

(defun test-await-poll ()
  "Test that polling waits are capped and polls cannot start at the deadline."
  (let ((now    100)
        (sleeps nil))
    (let ((client
            (client-create
             :request-function (lambda (&rest arguments)
                                 (declare (ignore arguments))
                                 (error "Waiting must not send a request."))
             :clock-function   (lambda () now)
             :sleep-function   (lambda (seconds)
                                 (push seconds sleeps)
                                 (incf now seconds)))))
      (check (eq t (cl-rfc8628:device-authentication-await-poll client 105 3))
             "a wait ending before expiry allows a poll")
      (check (null (cl-rfc8628:device-authentication-await-poll client 105 3))
             "a capped wait ending at expiry prevents a poll")
      (check (null (cl-rfc8628:device-authentication-await-poll client 105 3))
             "an expired deadline prevents a poll")
      (check (equal (reverse sleeps) '(3 2))
             "the first wait uses the delay, the second is capped, and expiry skips sleep"))))

(defun test-optional-scope ()
  "Test that device requests include the scope only if configured."
  (dolist (scope-arguments '(nil (:scope nil) (:scope "openid offline_access")))
    (let ((parameters nil))
      (let ((client
              (apply #'make-instance 'rfc8628-device-authentication-client
                     :issuer           "https://issuer.test"
                     :client-id        "test-client"
                     :device-code-path "/oauth2/device/code"
                     :token-path       "/oauth2/token"
                     :request-function (lambda (&key method url headers content)
                                         (declare (ignore method url headers))
                                         (setf parameters (quri:url-decode-params content))
                                         (values (request-code-response) 200 nil))
                     scope-arguments)))
        (device-authentication-request-code client))
      (let* ((scope    (getf scope-arguments :scope))
             (expected (list (cons "client_id" "test-client"))))
        (when scope
          (push (cons "scope" scope) expected))
        (check (and (= (length parameters) (length expected))
                    (subsetp expected parameters :test #'equal))
               "unexpected device authorization parameters for ~S" scope-arguments)))))

(defun test-complete-flow ()
  "Exercise request, pending and slow_down polls, and secure publication."
  (let ((requests            nil)
        (poll-count          0)
        (clock               0)
        (sleeps              nil)
        (opened-url          nil)
        (*saved-credentials* nil))
    (flet ((request (&key method url headers content)
             (push (list :method method :url url
                         :headers headers :content content)
                   requests)
             (cond
               ((url-suffix-p url "/oauth2/device/code")
                (values (request-code-response) 200 nil))
               ((url-suffix-p url "/oauth2/token")
                (incf poll-count)
                (case poll-count
                  (1
                   (values (json-encode
                            (json-object "error" "authorization_pending"))
                           200 nil))
                  (2
                   (values (json-encode (json-object "error" "slow_down"))
                           200 nil))
                  (t
                   (values (token-response) 200 nil))))
               (t
                (error "Unexpected test URL."))))
           (pause (seconds)
             (push seconds sleeps)
             (incf clock seconds)))
      (let* ((client (client-create
                      :request-function #'request
                      :sleep-function   #'pause
                      :clock-function   (lambda () clock)
                      :browser-function (lambda (url)
                                          (setf opened-url url)
                                          t)))
             (output (make-string-output-stream))
             (result (device-authentication-login client (test-manager)
                                                  :stream output)))
        (check (eq result t) "the device login reports success")
        (let ((credentials *saved-credentials*))
          (check (and credentials
                      (string= (oauth-credentials-account-id credentials)
                               "user-1"))
                 "the published credentials carry the token subject")
          (check (string= (oauth-credentials-refresh-token credentials)
                          "refresh-test")
                 "the published credentials are renewable")
          (check (let ((expires-at
                         (oauth-credentials-expires-at credentials)))
                   (and expires-at
                        (<= 890 (- expires-at (get-universal-time)) 910)))
                 "expires_in maps to a credential expiration"))
        (let ((displayed (get-output-stream-string output)))
          (check (search "USER-CODE" displayed)
                 "the user code is displayed for confirmation")
          (check (search "https://issuer.test/activate?user_code=USER-CODE"
                         displayed)
                 "the complete verification URL is displayed")
          (check (not (search "device-code-1" displayed))
                 "the secret device code is never displayed"))
        (check (string= opened-url
                        "https://issuer.test/activate?user_code=USER-CODE")
               "the browser opens the complete verification URL")
        (check (= poll-count 3)
               "polling continues through pending and slow_down responses")
        (check (equal (reverse sleeps) '(2 2 7))
               "a slow_down response widens the polling interval")
        (let ((code-request (request-named requests "/oauth2/device/code")))
          (check (and code-request
                      (search "client_id=" (getf code-request :content))
                      (search "scope=" (getf code-request :content)))
                 "the device code request carries the client and scopes"))
        (let ((token-request (request-named requests "/oauth2/token")))
          (check (and token-request
                      (search "device_code=device-code-1"
                              (getf token-request :content))
                      (search "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
                              (getf token-request :content)))
                 "the token poll carries the RFC 8628 grant and device code"))))))


;;;; -- Rejections --

(defun test-rejections ()
  "Test denial, expiry, timeout, and malformed server responses."
  (labels ((client-for (responder poll-timeout)
             (let ((clock 0))
               (client-create
                :request-function responder
                :sleep-function   (lambda (seconds) (incf clock seconds))
                :clock-function   (lambda () clock)
                :poll-timeout     poll-timeout)))

           (poll-responder (body status)
             (lambda (&key method url headers content)
               (declare (ignore method headers content))
               (if (url-suffix-p url "/oauth2/device/code")
                   (values (request-code-response) 200 nil)
                   (values body status nil))))

           (login (responder &key (poll-timeout cl-rfc8628::*device-authentication-timeout*))
             (device-authentication-login
              (client-for responder poll-timeout)
              (test-manager)
              :stream         (make-string-output-stream)
              :open-browser-p nil)))
    (expect-failure
     (lambda ()
       (login (poll-responder
               (json-encode (json-object "error" "access_denied")) 400)))
     ':poll :status 400 :code "access_denied")
    (expect-failure
     (lambda ()
       (login (poll-responder
               (json-encode (json-object "error" "access_denied")) 200)))
     ':poll :status 200 :code "access_denied")
    (expect-failure
     (lambda ()
       (login (poll-responder
               (json-encode (json-object "error" "expired_token")) 400)))
     ':poll :status 400 :code "expired_token")
    (expect-failure
     (lambda () (login (poll-responder "not-json" 200)))
     ':poll)
    (expect-failure
     (lambda ()
       (login (poll-responder
               (json-encode (json-object "access_token" "only-access")) 200)))
     ':credentials)
    (let ((*saved-credentials* nil))
      (expect-failure
       (lambda ()
         (login (poll-responder
                 (json-encode (json-object "error" "authorization_pending"))
                 400)))
       ':poll)
      (check (null *saved-credentials*)
             "an endless pending authorization publishes no credentials"))
    (let ((poll-count 0))
      (expect-failure
       (lambda ()
         (login (lambda (&key method url headers content)
                  (declare (ignore method headers content))
                  (if (url-suffix-p url "/oauth2/device/code")
                      (values (request-code-response) 200 nil)
                      (progn
                        (incf poll-count)
                        (values (json-encode (json-object "error" "authorization_pending"))
                                400 nil))))
                :poll-timeout 3))
       ':poll)
      (check (= poll-count 1) "polling does not issue a request at the deadline"))))


;;;; -- Request Code Validation --

(defun test-request-code-validation ()
  "Test that device authorization requires a safe verification URL and valid codes and expiry."
  (flet ((request-code (body)
           (device-authentication-request-code
            (client-create
             :request-function
             (lambda (&key method url headers content)
               (declare (ignore method url headers content))
               (values body 200 nil))))))
    (let* ((url "https://issuer.test/activate?user_code=USER-CODE")
           (authorization
             (request-code
              (json-encode
               (json-object
                "device_code" "device-code-1"
                "user_code" "USER-CODE"
                "verification_uri_complete" url
                "expires_in" 600)))))
      (check (equal (device-authorization-verification-url authorization) url)
             "the complete verification URL can be supplied on its own"))
    (expect-failure
     (lambda ()
       (request-code
        (json-encode
         (json-object
          "device_code" "device-code-1"
          "user_code" "USER-CODE"
          "expires_in" 600))))
     ':request-code)
    (expect-failure
     (lambda ()
       (request-code (json-encode (json-object "user_code" "ONLY-CODE"))))
     ':request-code)
    (expect-failure
     (lambda ()
       (request-code
        (json-encode
         (json-object
          "device_code" "device-code-1"
          "user_code" (format nil "EVIL~CCODE" #\Newline)
          "verification_uri" "https://issuer.test/activate"
          "expires_in" 600))))
     ':request-code)
    (expect-failure
     (lambda ()
       (request-code
        (json-encode
         (json-object
          "device_code" "device-code-1"
          "user_code" "USER-CODE"
          "verification_uri" "javascript:alert(1)"
          "expires_in" 600))))
     ':request-code)
    (expect-failure
     (lambda ()
       (request-code
        (json-encode
         (json-object
          "device_code" "device-code-1"
          "user_code" "USER-CODE"
          "verification_uri" "https://issuer.test/activate"
          "verification_uri_complete" "http://localhost.evil.example/activate"
          "expires_in" 600))))
     ':request-code)
    (expect-failure
     (lambda ()
       (request-code
        (json-encode
         (json-object
          "device_code" "device-code-1"
          "user_code" "USER-CODE"
          "verification_uri" "https://issuer.test/activate"))))
     ':request-code)))


;;;; -- Transport --

(defun call-with-device-http-response (status function)
  "Call FUNCTION with a loopback URL and return the received HTTP requests."
  (let* ((listener (usocket:socket-listen "127.0.0.1" 0 :element-type 'character))
         (url      (format nil "http://127.0.0.1:~D/token" (usocket:get-local-port listener)))
         (requests nil)
         (failure  nil)
         (thread   nil))
    (unwind-protect
         (progn
           (setf thread
                 (bordeaux-threads:make-thread
                  (lambda ()
                    (handler-case
                        (loop repeat 2
                              while (usocket:wait-for-input listener
                                                            :timeout    (if requests 0.2 5)
                                                            :ready-only t)
                              do (let ((peer (usocket:socket-accept listener)))
                                   (unwind-protect
                                        (let* ((stream (usocket:socket-stream peer))
                                               (line   (read-line stream))
                                               (length 0))
                                          (loop for header = (string-trim '(#\Return)
                                                                         (read-line stream))
                                                until (zerop (length header))
                                                do (when (search "Content-Length:" header
                                                                 :test #'char-equal)
                                                     (setf length
                                                           (parse-integer header :start 15))))
                                          (let ((content (make-string length)))
                                            (read-sequence content stream)
                                            (push (cons line content) requests))
                                          (let ((body (token-response)))
                                            (flet ((line (&rest parts)
                                                     (format stream "~{~A~}~C~C"
                                                             parts #\Return #\Linefeed)))
                                              (line "HTTP/1.1 " (if (rest requests) 200 status) " Test")
                                              (line "Content-Type: application/json")
                                              (line "Location: " url "/redirected")
                                              (line "Content-Length: " (length body))
                                              (line "Connection: close")
                                              (line)
                                              (write-string body stream)
                                              (finish-output stream))))
                                     (usocket:socket-close peer))))
                      (error (condition)
                        (setf failure condition))))
                  :name "device HTTP fixture"))
           (funcall function url))
      (when thread
        (bordeaux-threads:join-thread thread))
      (usocket:socket-close listener))
    (when failure
      (error failure))
    (nreverse requests)))

(defun test-device-http-transport ()
  "Test that the real Dexador API sends POST and returns redirects without following them."
  (dolist (status '(200 302 307))
    (let* ((content                 "client_id=test-client&device_code=device-code-1")
           (dexador:*default-proxy* nil)
           (requests
             (call-with-device-http-response
              status
              (lambda (url)
                (multiple-value-bind (body actual-status headers)
                    (device-authentication-request
                     :method  ':post
                     :url     url
                     :headers '(("Content-Type" . "application/x-www-form-urlencoded"))
                     :content content)
                  (check (= actual-status status) "the real transport preserves HTTP status")
                  (check (equal body (if (= status 200) (token-response) ""))
                         "the transport returns successful bodies and discards redirect bodies")
                  (when (/= status 200)
                    (check (equal (gethash "location" headers) (concatenate 'string url "/redirected"))
                           "the redirect headers are preserved")))))))
      (check (= (length requests) 1) "the real transport sends exactly one request")
      (check (equal (string-trim '(#\Return) (first (first requests))) "POST /token HTTP/1.1")
             "the loopback server receives a POST")
      (check (equal (rest (first requests)) content) "the loopback server receives the OAuth form"))))

(defun test-device-post-redirects ()
  "Test that a token poll rejects redirects without forwarding the OAuth request."
  (let ((request (fdefinition 'dexador:request)))
    (unwind-protect
         (dolist (status '(302 307))
           (let* ((requests      0)
                  (client
                    (client-create
                     :request-function
                     (lambda (&key method url headers content)
                       (if (url-suffix-p url "/oauth2/device/code")
                           (values (request-code-response) 200 nil)
                           (device-authentication-request :method  method
                                                          :url     url
                                                          :headers headers
                                                          :content content)))))
                  (authorization (device-authentication-request-code client)))
             (setf (fdefinition 'dexador:request)
                   (lambda (url &key method content headers force-string keep-alive
                                    max-redirects connect-timeout read-timeout)
                     (declare (ignore headers force-string keep-alive connect-timeout read-timeout))
                     (check (eq method :post) "the transport explicitly requests POST")
                     (incf requests)
                     (check (equal url "https://issuer.test/oauth2/token")
                            "the POST goes to the configured token endpoint")
                     (check (eql max-redirects 0)
                            "the transport must not forward the OAuth request")
                     (check (equal (rest (assoc "device_code" (quri:url-decode-params content)
                                                :test #'equal))
                                   "device-code-1")
                            "the POST carries the OAuth device code")
                     (let ((headers (make-hash-table :test #'equal)))
                       (setf (gethash "location" headers) "https://other.test/token")
                       (cond ((> requests 1)
                              (values (token-response) 200 nil))
                             ((= status 307)
                              (values (json-encode (json-object "error" "authorization_pending"))
                                      status headers))
                             (t
                              (values (token-response) status headers))))))
             (expect-failure
              (lambda () (rfc8628-device-authentication-poll-for-tokens client authorization))
              ':poll :status status)
             (check (= requests 1) "the redirect ends polling after one request")))
      (setf (fdefinition 'dexador:request) request))))


;;;; -- Support --

(defun test-support ()
  "Test JWT claims, redaction, and error code extraction."
  (check (string= (jwt-subject (jwt (json-object "sub" "subject-1")))
                  "subject-1")
         "jwt-subject reads the unverified subject claim")
  ;; The same subject encoded as raw UTF-8 and a JSON Unicode escape.
  (dolist (token '("x.eyJzdWIiOiJBw6kifQ.y" "x.eyJzdWIiOiJBXHUwMGU5In0.y"))
    (check (equal (jwt-subject token) "Aé")
           "jwt-subject reads Unicode independently of JSON escaping"))
  (check (null (jwt-subject "x.eyJzdWIiOiJB_yJ9.y"))
         "jwt-subject rejects an invalid UTF-8 byte in a JSON string")
  (check (null (jwt-subject "not-a-jwt"))
         "jwt-subject tolerates malformed tokens")
  (check (integerp (jwt-expiration (jwt (json-object "exp" 1000))))
         "jwt-expiration converts Unix expirations")
  (check (string= (oauth-error-code
                   (json-encode (json-object "error" "slow_down")))
                  "slow_down")
         "oauth-error-code reads plain error strings")
  (check (string= (redact-exact-string-values
                   "code secret-1 tail" '("secret-1") "[X]")
                  "code [X] tail")
         "exact redaction replaces whole secrets")
  (let ((marker (safe-redaction-marker "[MARKER]" '("MARK"))))
    (check (not (search "MARK" marker))
           "the redaction marker never contains a secret")))

(defun test-client-configuration ()
  "Test that valid client settings are used and invalid settings are rejected."
  (flet ((client (issuer client-id timeout &key (scope "openid"))
           (make-instance 'rfc8628-device-authentication-client
                          :issuer issuer :client-id client-id :poll-timeout timeout
                          :device-code-path "/device" :token-path "/token" :scope scope)))
    (let ((instance (client "https://issuer.test///" "client" 5)))
      (check (string= (cl-rfc8628:device-authentication-client-issuer instance)
                      "https://issuer.test")
             "the client normalizes the issuer")
      (check (functionp (cl-rfc8628:device-authentication-client-request-function instance))
             "the client supplies its request default")
      (check (functionp (cl-rfc8628:device-authentication-client-poll-function instance))
             "the client supplies its polling default"))
    (dolist (configuration '(("///" "client" 5)
                             ("https://issuer.test" "" 5)
                             ("https://issuer.test" "client" 0)
                             ("https://issuer.test" "client" 5 :scope "")
                             ("https://issuer.test" "client" 5 :scope 1)))
      (expect-failure (lambda () (apply #'client configuration)) ':configuration))))


;;;; -- Entry --

(defun run-tests ()
  "Run the cl-rfc8628 tests and return true on success."
  (setf *assertions* 0)
  (test-support)
  (test-client-configuration)
  (test-await-poll)
  (test-optional-scope)
  (test-complete-flow)
  (test-rejections)
  (test-request-code-validation)
  (test-device-http-transport)
  (test-device-post-redirects)
  (cl-rfc8628::run-manager-tests)
  (run-refresh-tests)
  (format t "~&~D cl-rfc8628 assertions passed.~%" *assertions*)
  t)
