# Native registration: status provenance
A NavigationRem consumer calls the provider's +30 slot at FEC07E. It does
not branch on r0 after the call; FEC082–8C prepares its string adapter,
and FEC094 initializes the numeric version accumulator to zero. Empty or
undigitized text can therefore reach a setter with numeric zero.

At the RM producer, E12EB4 returns 0x34 for raw states other than 2 or 7
(E12F56) but still assigns an initialized output value at E12F5E. In
accepted states it reads via E115B8. Earlier callback and flag controls
do not close this gap. Capture +28 reported state 2, +14 success and a
real resource read, and +30 status 0 with a nonempty, provenance-bound
version record from the same provider. Check cold open, close, and reopen.
Keep unavailable and actual version zero distinguishable. Do not
inject a plausible string or ID to validate the workflow.

Static evidence only. No completed live open or DBVersion.
