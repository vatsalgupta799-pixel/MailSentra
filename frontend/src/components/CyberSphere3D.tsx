import React, { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { motion, AnimatePresence } from 'motion/react';
import { ScanIncident } from '../types';
import { Shield, AlertTriangle, ShieldAlert, Globe2, ChevronRight } from 'lucide-react';
import { buttonTapProps, socSpring, SOC_EASE } from './motion/SocMotion';

interface CyberSphere3DProps {
  scans: ScanIncident[];
  totalScanned: number;
  maliciousCount: number;
  suspiciousCount: number;
  cleanCount: number;
  onSelectScan?: (scanId: number) => void;
  forceFallback?: boolean;
}

function isWebGLSupported(): boolean {
  try {
    const canvas = document.createElement('canvas');
    return Boolean(
      window.WebGLRenderingContext &&
        (canvas.getContext('webgl') || canvas.getContext('experimental-webgl'))
    );
  } catch {
    return false;
  }
}

function getTierHex(tier: string): number {
  if (tier === 'MALICIOUS') return 0xf43f5e; // rose-500
  if (tier === 'SUSPICIOUS') return 0xf59e0b; // amber-500
  return 0x10b981; // emerald-500
}

export const CyberSphere3D: React.FC<CyberSphere3DProps> = ({
  scans,
  totalScanned,
  maliciousCount: _maliciousCount,
  suspiciousCount: _suspiciousCount,
  cleanCount: _cleanCount,
  onSelectScan,
  forceFallback = false,
}) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [webglAvailable, setWebglAvailable] = useState<boolean>(() => !forceFallback && isWebGLSupported());
  const [selectedNode, setSelectedNode] = useState<ScanIncident | null>(
    scans.find((s) => s.risk_tier !== 'CLEAN') || scans[0] || null
  );

  useEffect(() => {
    setWebglAvailable(!forceFallback && isWebGLSupported());
  }, [forceFallback]);

  useEffect(() => {
    if (!selectedNode && scans.length > 0) {
      setSelectedNode(scans.find((s) => s.risk_tier !== 'CLEAN') || scans[0]);
    }
  }, [scans]);

  useEffect(() => {
    if (!webglAvailable || !mountRef.current) return;

    const container = mountRef.current;
    const width = container.clientWidth || 520;
    const height = container.clientHeight || 340;

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    } catch {
      setWebglAvailable(false);
      return;
    }

    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(width, height);
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0, 0.3, 6.2);

    // Lighting
    const ambient = new THREE.AmbientLight(0x94a3b8, 0.8);
    scene.add(ambient);
    const cyanLight = new THREE.PointLight(0x22d3ee, 2.2, 20);
    cyanLight.position.set(4, 3, 4);
    scene.add(cyanLight);
    const purpleLight = new THREE.PointLight(0x8b5cf6, 1.5, 20);
    purpleLight.position.set(-4, -3, 2);
    scene.add(purpleLight);

    const rootGroup = new THREE.Group();
    scene.add(rootGroup);

    // 1. Holographic Wireframe Geodesic Sphere
    const sphereGeo = new THREE.IcosahedronGeometry(1.75, 2);
    const wireMat = new THREE.MeshBasicMaterial({
      color: 0x06b6d4,
      wireframe: true,
      transparent: true,
      opacity: 0.24,
    });
    const sphereWire = new THREE.Mesh(sphereGeo, wireMat);
    rootGroup.add(sphereWire);

    // Inner core glow sphere
    const coreGeo = new THREE.SphereGeometry(1.22, 28, 28);
    const coreMat = new THREE.MeshPhongMaterial({
      color: 0x0f172a,
      emissive: 0x083344,
      emissiveIntensity: 0.8,
      transparent: true,
      opacity: 0.85,
      shininess: 60,
    });
    const coreMesh = new THREE.Mesh(coreGeo, coreMat);
    rootGroup.add(coreMesh);

    // 2. Orbital Cyber-Defense Rings
    const ringGeo1 = new THREE.TorusGeometry(2.25, 0.012, 12, 96);
    const ringMat1 = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.35 });
    const ring1 = new THREE.Mesh(ringGeo1, ringMat1);
    ring1.rotation.x = Math.PI * 0.38;
    ring1.rotation.y = Math.PI * 0.12;
    rootGroup.add(ring1);

    const ringGeo2 = new THREE.TorusGeometry(2.55, 0.008, 12, 96);
    const ringMat2 = new THREE.MeshBasicMaterial({ color: 0x8b5cf6, transparent: true, opacity: 0.25 });
    const ring2 = new THREE.Mesh(ringGeo2, ringMat2);
    ring2.rotation.x = -Math.PI * 0.28;
    ring2.rotation.z = Math.PI * 0.2;
    rootGroup.add(ring2);

    // 3. Ambient Digital Particle Field
    const particleCount = 160;
    const posArray = new Float32Array(particleCount * 3);
    for (let i = 0; i < particleCount; i++) {
      const r = 2.8 + Math.random() * 2.4;
      const theta = Math.random() * Math.PI * 2;
      const phi = Math.acos(2 * Math.random() - 1);
      posArray[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      posArray[i * 3 + 1] = r * Math.sin(phi) * Math.sin(theta);
      posArray[i * 3 + 2] = r * Math.cos(phi);
    }
    const particlesGeo = new THREE.BufferGeometry();
    particlesGeo.setAttribute('position', new THREE.BufferAttribute(posArray, 3));
    const particlesMat = new THREE.PointsMaterial({
      color: 0x38bdf8,
      size: 0.035,
      transparent: true,
      opacity: 0.55,
    });
    const particles = new THREE.Points(particlesGeo, particlesMat);
    scene.add(particles);

    // 4. Actual Scan Nodes mapped onto sphere surface + network arcs
    const nodeMeshes: THREE.Mesh[] = [];
    const nodeScanMap = new Map<THREE.Object3D, ScanIncident>();
    const displayScans = scans.slice(0, 12);
    const nodePositions: THREE.Vector3[] = [];

    displayScans.forEach((scan, idx) => {
      const goldenAngle = Math.PI * (3 - Math.sqrt(5));
      const y = 1 - (idx / Math.max(1, displayScans.length - 1)) * 1.6 - 0.2;
      const radiusAtY = Math.sqrt(Math.max(0.05, 1 - y * y));
      const theta = goldenAngle * idx;
      const r = 1.82;

      const pos = new THREE.Vector3(
        Math.cos(theta) * radiusAtY * r,
        y * r * 0.85,
        Math.sin(theta) * radiusAtY * r
      );
      nodePositions.push(pos);

      const nodeSize = scan.risk_tier === 'MALICIOUS' ? 0.095 : scan.risk_tier === 'SUSPICIOUS' ? 0.08 : 0.06;
      const nodeGeo = new THREE.SphereGeometry(nodeSize, 16, 16);
      const nodeMat = new THREE.MeshBasicMaterial({ color: getTierHex(scan.risk_tier) });
      const nodeMesh = new THREE.Mesh(nodeGeo, nodeMat);
      nodeMesh.position.copy(pos);
      rootGroup.add(nodeMesh);
      nodeMeshes.push(nodeMesh);
      nodeScanMap.set(nodeMesh, scan);

      // Subtle connecting arc to core
      const lineGeo = new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(0, 0, 0), pos]);
      const lineMat = new THREE.LineBasicMaterial({
        color: getTierHex(scan.risk_tier),
        transparent: true,
        opacity: 0.35,
      });
      rootGroup.add(new THREE.Line(lineGeo, lineMat));
    });

    // Connect adjacent threat nodes with subtle arcs
    for (let i = 0; i < nodePositions.length - 1; i++) {
      const p1 = nodePositions[i];
      const p2 = nodePositions[i + 1];
      const mid = p1.clone().add(p2).multiplyScalar(0.5).normalize().multiplyScalar(2.18);
      const curve = new THREE.QuadraticBezierCurve3(p1, mid, p2);
      const arcGeo = new THREE.BufferGeometry().setFromPoints(curve.getPoints(20));
      const arcMat = new THREE.LineBasicMaterial({ color: 0x22d3ee, transparent: true, opacity: 0.22 });
      rootGroup.add(new THREE.Line(arcGeo, arcMat));
    }

    // Mouse parallax & raycasting for clicking nodes
    const pointer = new THREE.Vector2(0, 0);
    const raycaster = new THREE.Raycaster();
    let targetRotX = 0;
    let targetRotY = 0;

    const onPointerMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      targetRotY = pointer.x * 0.35;
      targetRotX = pointer.y * 0.2;
    };

    const onClick = (e: MouseEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(nodeMeshes, false);
      if (hits.length > 0) {
        const hitScan = nodeScanMap.get(hits[0].object);
        if (hitScan) setSelectedNode(hitScan);
      }
    };

    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('click', onClick);

    const onResize = () => {
      if (!container) return;
      const w = container.clientWidth || 520;
      const h = container.clientHeight || 340;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', onResize);

    const prefersReducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    let animId = 0;
    let isVisible = !document.hidden;

    const onVisibility = () => {
      isVisible = !document.hidden;
    };
    document.addEventListener('visibilitychange', onVisibility);

    const animate = () => {
      animId = requestAnimationFrame(animate);
      if (!isVisible) return;

      if (!prefersReducedMotion) {
        rootGroup.rotation.y += 0.0028 + (targetRotY - rootGroup.rotation.y * 0.1) * 0.005;
        rootGroup.rotation.x += (targetRotX - rootGroup.rotation.x) * 0.03;
        ring1.rotation.z += 0.003;
        ring2.rotation.y -= 0.002;
        particles.rotation.y -= 0.0008;
      }
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      document.removeEventListener('visibilitychange', onVisibility);
      window.removeEventListener('resize', onResize);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('click', onClick);
      renderer.dispose();
    };
  }, [webglAvailable, scans]);

  return (
    <div className="soc-glass rounded-2xl p-5 relative overflow-hidden">
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        {/* 3D Viewport or CSS-3D Fallback */}
        <div className="lg:col-span-7 relative h-[320px] rounded-xl bg-slate-950/70 border border-cyan-500/20 overflow-hidden">
          {webglAvailable ? (
            <div ref={mountRef} className="w-full h-full cursor-grab active:cursor-grabbing" />
          ) : (
            <div className="w-full h-full flex flex-col items-center justify-center relative soc-cyber-grid p-6">
              <div className="w-44 h-44 rounded-full border-2 border-cyan-400/40 flex items-center justify-center relative shadow-[0_0_50px_rgba(34,211,238,0.2)]">
                <div className="w-32 h-32 rounded-full border border-indigo-400/40 flex items-center justify-center">
                  <Globe2 className="w-12 h-12 text-cyan-400" />
                </div>
              </div>
              <p className="text-[11px] font-mono text-cyan-300/80 mt-4">
                2D Tactical Fallback Mode (WebGL Disabled/Unavailable)
              </p>
            </div>
          )}

          {/* Top-left HUD badge */}
          <div className="absolute top-3 left-3 pointer-events-none flex items-center space-x-2 px-2.5 py-1 rounded-md bg-slate-950/80 border border-cyan-500/30 text-[10px] font-mono text-cyan-300">
            <span className="w-1.5 h-1.5 rounded-full bg-cyan-400 animate-pulse" />
            <span>HOLOGRAPHIC THREAT CORE • {scans.length} ACTIVE NODES</span>
          </div>

          {/* Bottom-left legend */}
          <div className="absolute bottom-3 left-3 pointer-events-none flex items-center space-x-3 px-2.5 py-1 rounded-md bg-slate-950/80 border border-slate-800 text-[10px] font-mono text-slate-300">
            <span className="flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-500" />
              <span>Clean</span>
            </span>
            <span className="flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-amber-500" />
              <span>Suspicious</span>
            </span>
            <span className="flex items-center space-x-1.5">
              <span className="w-2 h-2 rounded-full bg-rose-500" />
              <span>Malicious</span>
            </span>
          </div>
        </div>

        {/* Interactive Node Inspector Panel */}
        <div className="lg:col-span-5 space-y-4">
          <div>
            <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
              3D Telemetry Node Inspector
            </div>
            <h2 className="text-lg font-bold text-white mt-0.5">
              Cyber-Defense Arbitration Core
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Click any glowing node on the 3D sphere or select a threat tier below to inspect live RiskEngine telemetry.
            </p>
          </div>

          {/* 3-Tier Quick Node Selector */}
          {scans.length > 0 && (
            <div className="flex flex-wrap gap-2">
              {(
                [
                  { tier: 'CLEAN', label: 'Clean', dotColor: 'bg-emerald-500' },
                  { tier: 'SUSPICIOUS', label: 'Suspicious', dotColor: 'bg-amber-500' },
                  { tier: 'MALICIOUS', label: 'Malicious', dotColor: 'bg-rose-500' },
                ] as const
              ).map(({ tier, label, dotColor }) => {
                const match = [...scans].reverse().find((s) => s.risk_tier === tier);
                const active = selectedNode?.risk_tier === tier;
                return (
                  <motion.button
                    key={tier}
                    disabled={!match}
                    onClick={() => match && setSelectedNode(match)}
                    whileHover={match ? { y: -1 } : undefined}
                    whileTap={match ? { scale: 0.96 } : undefined}
                    transition={socSpring}
                    className={`relative flex items-center space-x-1.5 px-3 py-1 rounded-md text-[11px] font-mono border transition-colors ${
                      active
                        ? 'border-cyan-400/60 text-white'
                        : match
                        ? 'bg-slate-900/70 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700'
                        : 'bg-slate-950/40 border-slate-800/50 text-slate-600 cursor-not-allowed'
                    }`}
                  >
                    {active && (
                      <motion.div
                        layoutId="cyber-sphere-tier-pill"
                        transition={socSpring}
                        className="absolute inset-0 rounded-md bg-cyan-500/20"
                      />
                    )}
                    <span className={`w-2 h-2 rounded-full relative z-10 ${dotColor}`} />
                    <span className="relative z-10">{label}</span>
                  </motion.button>
                );
              })}
            </div>
          )}

          <AnimatePresence mode="wait">
            {selectedNode ? (
              <motion.div
                key={selectedNode.id}
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, y: -4 }}
                transition={{ duration: 0.18, ease: SOC_EASE }}
                className="p-4 rounded-xl bg-slate-950/75 border border-slate-800/90 space-y-2.5"
              >
                <div className="flex items-center justify-between">
                  <span
                    className={`inline-flex items-center space-x-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                      selectedNode.risk_tier === 'MALICIOUS'
                        ? 'bg-rose-500/15 text-rose-400 border-rose-500/40'
                        : selectedNode.risk_tier === 'SUSPICIOUS'
                        ? 'bg-amber-500/15 text-amber-400 border-amber-500/40'
                        : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/40'
                    }`}
                  >
                    {selectedNode.risk_tier === 'MALICIOUS' ? (
                      <ShieldAlert className="w-3 h-3" />
                    ) : selectedNode.risk_tier === 'SUSPICIOUS' ? (
                      <AlertTriangle className="w-3 h-3" />
                    ) : (
                      <Shield className="w-3 h-3" />
                    )}
                    <span>{selectedNode.risk_tier}</span>
                  </span>
                  <span className="text-xs font-mono text-cyan-300">
                    Risk Score: <strong>{selectedNode.risk_score.toFixed(1)}</strong> / 100
                  </span>
                </div>

                <div className="text-xs font-semibold text-white truncate">
                  {selectedNode.subject || 'Untitled Email Payload'}
                </div>
                <div className="text-[11px] font-mono text-slate-400 truncate">
                  Sender: {selectedNode.sender || '<Unknown>'}
                </div>
                <p className="text-[11px] text-slate-300 line-clamp-2 leading-relaxed">
                  {selectedNode.verdict_summary || 'Deterministic multi-module analysis completed.'}
                </p>

                {onSelectScan && (
                  <motion.button
                    onClick={() => onSelectScan(selectedNode.id)}
                    {...buttonTapProps}
                    className="inline-flex items-center space-x-1 text-[11px] font-medium text-cyan-400 hover:text-cyan-300 pt-1"
                  >
                    <span>Inspect Full Forensic Report</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </motion.button>
                )}
              </motion.div>
            ) : (
              <motion.div
                key="empty-node"
                initial={{ opacity: 0 }}
                animate={{ opacity: 1 }}
                exit={{ opacity: 0 }}
                className="p-4 rounded-xl bg-slate-950/60 border border-slate-800 text-xs text-slate-400"
              >
                No email scans recorded yet ({totalScanned} total). Upload an `.eml` payload in Email Scanner to populate live 3D threat nodes.
              </motion.div>
            )}
          </AnimatePresence>
        </div>
      </div>
    </div>
  );
};
