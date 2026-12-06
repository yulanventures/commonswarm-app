Pod::Spec.new do |s|
  s.name             = 'CommonSwarmControlKey'
  s.version          = '0.1.0'
  s.summary          = 'Non-extractable iOS Secure Enclave / Keychain ECDSA P-256 signing module for CommonSwarm Mobile.'
  s.description      = 'Generates, looks up, signs with, and deletes non-extractable ECDSA P-256 keys inside iOS Secure Enclave (with non-extractable Keychain fallback on iOS Simulator).'
  s.license          = 'MIT'
  s.author           = 'CommonSwarm'
  s.homepage         = 'https://github.com/yulanventures/commonswarm-app'
  s.platforms        = { :ios => '16.4' }
  s.swift_version    = '5.9'
  s.source           = { git: 'https://github.com/yulanventures/commonswarm-app.git', tag: '0.1.0' }
  s.static_framework = true

  s.dependency 'ExpoModulesCore'
  s.frameworks = 'Security'

  s.source_files = '**/*.{h,m,swift}'
  s.pod_target_xcconfig = {
    'DEFINES_MODULE' => 'YES',
    'SWIFT_COMPILATION_MODE' => 'wholemodule'
  }
end
