"""
AI-Driven Cybersecurity Risk Management Tool with GUI
Combining risk assessment, agile management, and GUI in a single file
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
from datetime import datetime, timedelta
import json
import os
import random
from collections import defaultdict

class CyberRiskManagerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("AI Cybersecurity Risk Manager")
        self.root.geometry("1200x800")
        
        # Initialize data structures
        self.risk_data = []
        self.backlog = []
        self.sprint_tasks = []
        self.current_sprint = 1
        self.sprint_start = datetime.now()
        self.sprint_end = self.sprint_start + timedelta(days=14)
        self.load_data()
        
        # Setup GUI
        self.setup_gui()
        
        # Add sample data if empty
        if not self.risk_data:
            self.add_sample_data()
            self.refresh_all()

    def setup_gui(self):
        """Create and arrange all GUI components"""
        # Create notebook (tabs)
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True)
        
        # Create tabs
        self.tab_dashboard = ttk.Frame(self.notebook)
        self.tab_risk = ttk.Frame(self.notebook)
        self.tab_sprint = ttk.Frame(self.notebook)
        self.tab_backlog = ttk.Frame(self.notebook)
        
        self.notebook.add(self.tab_dashboard, text="Dashboard")
        self.notebook.add(self.tab_risk, text="Risk Assessment")
        self.notebook.add(self.tab_sprint, text="Sprint Management")
        self.notebook.add(self.tab_backlog, text="Backlog")
        
        # Build each tab
        self.build_dashboard_tab()
        self.build_risk_tab()
        self.build_sprint_tab()
        self.build_backlog_tab()
        
        # Status bar
        self.status_var = tk.StringVar()
        self.status_bar = ttk.Label(self.root, textvariable=self.status_var, relief=tk.SUNKEN)
        self.status_bar.pack(fill=tk.X)
        self.update_status("Ready")

    def build_dashboard_tab(self):
        """Build the dashboard tab with summary information"""
        # Risk summary frame
        summary_frame = ttk.LabelFrame(self.tab_dashboard, text="Risk Summary", padding=10)
        summary_frame.pack(fill=tk.X, padx=5, pady=5)
        
        # Metrics
        metrics = [
            ("Total Assets", len(self.risk_data)),
            ("High Risk", len([r for r in self.risk_data if r['risk_score'] >= 8])),
            ("Medium Risk", len([r for r in self.risk_data if 5 <= r['risk_score'] < 8])),
            ("Low Risk", len([r for r in self.risk_data if r['risk_score'] < 5]))
        ]
        
        for i, (label, value) in enumerate(metrics):
            ttk.Label(summary_frame, text=f"{label}:").grid(row=0, column=i*2, sticky=tk.E)
            ttk.Label(summary_frame, text=str(value), font=('Arial', 12, 'bold')).grid(row=0, column=i*2+1, sticky=tk.W)
        
        # Sprint progress
        sprint_frame = ttk.LabelFrame(self.tab_dashboard, text="Current Sprint", padding=10)
        sprint_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Label(sprint_frame, text=f"Sprint {self.current_sprint}").grid(row=0, column=0)
        ttk.Label(sprint_frame, text=f"Days remaining: {(self.sprint_end - datetime.now()).days}").grid(row=0, column=1)
        
        # High risk assets
        risk_frame = ttk.LabelFrame(self.tab_dashboard, text="High Risk Assets", padding=10)
        risk_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("asset_id", "risk_score", "threat_type", "department")
        self.risk_tree = ttk.Treeview(risk_frame, columns=columns, show="headings")
        
        for col in columns:
            self.risk_tree.heading(col, text=col.replace("_", " ").title())
            self.risk_tree.column(col, width=100)
        
        self.risk_tree.pack(fill=tk.BOTH, expand=True)
        
        # Add scrollbar
        scrollbar = ttk.Scrollbar(risk_frame, orient=tk.VERTICAL, command=self.risk_tree.yview)
        self.risk_tree.configure(yscroll=scrollbar.set)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Populate with high risk items
        high_risk = sorted([r for r in self.risk_data if r['risk_score'] >= 5], 
                          key=lambda x: x['risk_score'], reverse=True)
        for item in high_risk[:10]:  # Show top 10
            self.risk_tree.insert("", tk.END, values=(
                item['asset_id'], item['risk_score'], 
                item['threat_type'], item['department']
            ))

    def build_risk_tab(self):
        """Build the risk assessment tab"""
        # Risk assessment form
        form_frame = ttk.LabelFrame(self.tab_risk, text="New Risk Assessment", padding=10)
        form_frame.pack(fill=tk.X, padx=5, pady=5)
        
        # Form fields
        fields = [
            ("Asset ID", "asset_id"),
            ("Department", "department"),
            ("Threat Type", "threat_type"),
            ("Vulnerability Score (1-10)", "vulnerability_score"),
            ("Impact Score (1-10)", "impact_score")
        ]
        
        self.risk_vars = {}
        for i, (label, name) in enumerate(fields):
            ttk.Label(form_frame, text=label).grid(row=i, column=0, sticky=tk.E, padx=5, pady=2)
            if "Score" in label:
                var = tk.IntVar()
                spin = ttk.Spinbox(form_frame, from_=1, to=10, textvariable=var)
                spin.grid(row=i, column=1, sticky=tk.W, padx=5, pady=2)
                self.risk_vars[name] = var
            else:
                var = tk.StringVar()
                entry = ttk.Entry(form_frame, textvariable=var)
                entry.grid(row=i, column=1, sticky=tk.W, padx=5, pady=2)
                self.risk_vars[name] = var
        
        # Submit button
        ttk.Button(form_frame, text="Assess Risk", command=self.assess_risk).grid(row=len(fields), column=1, sticky=tk.E, pady=5)
        
        # Recent assessments
        recent_frame = ttk.LabelFrame(self.tab_risk, text="Recent Assessments", padding=10)
        recent_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("timestamp", "asset_id", "risk_score", "threat_type")
        self.recent_tree = ttk.Treeview(recent_frame, columns=columns, show="headings")
        
        for col in columns:
            self.recent_tree.heading(col, text=col.replace("_", " ").title())
            self.recent_tree.column(col, width=100)
        
        self.recent_tree.pack(fill=tk.BOTH, expand=True)
        
        # Populate with recent items
        for item in self.risk_data[-10:]:  # Show last 10
            self.recent_tree.insert("", tk.END, values=(
                item['timestamp'], item['asset_id'], 
                item['risk_score'], item['threat_type']
            ))

    def build_sprint_tab(self):
        """Build the sprint management tab"""
        # Sprint info
        info_frame = ttk.LabelFrame(self.tab_sprint, text="Current Sprint", padding=10)
        info_frame.pack(fill=tk.X, padx=5, pady=5)
        
        ttk.Label(info_frame, text=f"Sprint {self.current_sprint}").grid(row=0, column=0)
        ttk.Label(info_frame, text=f"Start: {self.sprint_start.strftime('%Y-%m-%d')}").grid(row=0, column=1)
        ttk.Label(info_frame, text=f"End: {self.sprint_end.strftime('%Y-%m-%d')}").grid(row=0, column=2)
        ttk.Label(info_frame, text=f"Days remaining: {(self.sprint_end - datetime.now()).days}").grid(row=0, column=3)
        
        # Sprint tasks
        task_frame = ttk.LabelFrame(self.tab_sprint, text="Sprint Tasks", padding=10)
        task_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("id", "description", "priority", "effort", "completed")
        self.sprint_tree = ttk.Treeview(task_frame, columns=columns, show="headings")
        
        for col in columns:
            self.sprint_tree.heading(col, text=col.title())
            self.sprint_tree.column(col, width=100)
        
        self.sprint_tree.pack(fill=tk.BOTH, expand=True)
        
        # Complete task button
        ttk.Button(task_frame, text="Mark as Complete", command=self.complete_task).pack(side=tk.LEFT, pady=5)
        
        # New sprint button
        ttk.Button(task_frame, text="Start New Sprint", command=self.new_sprint).pack(side=tk.RIGHT, pady=5)
        
        # Populate sprint tasks
        self.refresh_sprint_tasks()

    def build_backlog_tab(self):
        """Build the backlog management tab"""
        # Add to backlog
        add_frame = ttk.LabelFrame(self.tab_backlog, text="Add to Backlog", padding=10)
        add_frame.pack(fill=tk.X, padx=5, pady=5)
        
        fields = [
            ("Description", "description"),
            ("Priority (1-5)", "priority"),
            ("Effort (1-10)", "effort")
        ]
        
        self.backlog_vars = {}
        for i, (label, name) in enumerate(fields):
            ttk.Label(add_frame, text=label).grid(row=i, column=0, sticky=tk.E, padx=5, pady=2)
            if name in ("priority", "effort"):
                var = tk.IntVar()
                spin = ttk.Spinbox(add_frame, from_=1, to=10 if name == "effort" else 5, textvariable=var)
                spin.grid(row=i, column=1, sticky=tk.W, padx=5, pady=2)
                self.backlog_vars[name] = var
            else:
                var = tk.StringVar()
                entry = ttk.Entry(add_frame, textvariable=var)
                entry.grid(row=i, column=1, sticky=tk.W, padx=5, pady=2)
                self.backlog_vars[name] = var
        
        ttk.Button(add_frame, text="Add to Backlog", command=self.add_to_backlog).grid(row=len(fields), column=1, sticky=tk.E, pady=5)
        
        # Backlog items
        backlog_frame = ttk.LabelFrame(self.tab_backlog, text="Backlog Items", padding=10)
        backlog_frame.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        
        columns = ("id", "description", "priority", "effort", "created")
        self.backlog_tree = ttk.Treeview(backlog_frame, columns=columns, show="headings")
        
        for col in columns:
            self.backlog_tree.heading(col, text=col.title())
            self.backlog_tree.column(col, width=100)
        
        self.backlog_tree.pack(fill=tk.BOTH, expand=True)
        
        # Plan sprint button
        ttk.Button(backlog_frame, text="Plan Sprint (Capacity:)", command=self.plan_sprint_dialog).pack(side=tk.RIGHT, pady=5)
        
        # Populate backlog
        self.refresh_backlog()

    def assess_risk(self):
        """Assess risk based on form input"""
        try:
            asset_data = {
                'asset_id': self.risk_vars['asset_id'].get(),
                'department': self.risk_vars['department'].get(),
                'threat_type': self.risk_vars['threat_type'].get(),
                'vulnerability_score': self.risk_vars['vulnerability_score'].get(),
                'impact_score': self.risk_vars['impact_score'].get()
            }
            
            # Simple risk calculation
            risk_score = min(10, asset_data['vulnerability_score'] + asset_data['impact_score'])
            
            record = {
                'timestamp': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'asset_id': asset_data['asset_id'],
                'threat_type': asset_data['threat_type'],
                'risk_score': risk_score,
                'department': asset_data['department'],
                'vulnerability_score': asset_data['vulnerability_score'],
                'impact_score': asset_data['impact_score']
            }
            
            self.risk_data.append(record)
            self.save_data()
            self.refresh_all()
            
            # Show recommendations
            recommendations = self.get_recommendations(risk_score)
            messagebox.showinfo(
                "Risk Assessment Complete",
                f"Risk Score: {risk_score}\n\nRecommendations:\n- " + "\n- ".join(recommendations)
            )
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to assess risk: {str(e)}")

    def get_recommendations(self, risk_score):
        """Generate recommendations based on risk score"""
        if risk_score >= 8:
            return [
                "Immediate patching required",
                "Isolate asset from network",
                "Initiate incident response protocol"
            ]
        elif risk_score >= 5:
            return [
                "Schedule patching within 24 hours",
                "Increase monitoring",
                "Review access controls"
            ]
        else:
            return [
                "Include in next security update cycle",
                "Standard monitoring sufficient"
            ]

    def add_to_backlog(self):
        """Add new item to backlog"""
        try:
            task = {
                'description': self.backlog_vars['description'].get(),
                'priority': self.backlog_vars['priority'].get(),
                'effort': self.backlog_vars['effort'].get(),
                'created': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'completed': False
            }
            
            task['id'] = len(self.backlog) + 1
            self.backlog.append(task)
            self.save_data()
            self.refresh_backlog()
            
            # Clear form
            for var in self.backlog_vars.values():
                if isinstance(var, tk.StringVar):
                    var.set("")
                else:
                    var.set(1)
            
            self.update_status(f"Added to backlog: {task['description']}")
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to add to backlog: {str(e)}")

    def plan_sprint_dialog(self):
        """Show dialog to plan sprint with capacity"""
        dialog = tk.Toplevel(self.root)
        dialog.title("Plan Sprint")
        dialog.geometry("300x150")
        
        ttk.Label(dialog, text="Enter Team Capacity (1-20):").pack(pady=10)
        
        capacity_var = tk.IntVar(value=10)
        ttk.Spinbox(dialog, from_=1, to=20, textvariable=capacity_var).pack(pady=5)
        
        def plan():
            self.plan_sprint(capacity_var.get())
            dialog.destroy()
        
        ttk.Button(dialog, text="Plan Sprint", command=plan).pack(pady=10)

    def plan_sprint(self, team_capacity):
        """Plan sprint tasks from backlog"""
        self.sprint_tasks = []
        remaining = team_capacity
        
        # Sort backlog by priority (highest first)
        sorted_backlog = sorted(
            [t for t in self.backlog if not t.get('completed', False)],
            key=lambda x: x.get('priority', 0), reverse=True
        )
        
        for task in sorted_backlog:
            if task.get('effort', 0) <= remaining:
                self.sprint_tasks.append(task)
                remaining -= task['effort']
                if remaining <= 0:
                    break
        
        # Update sprint dates
        self.sprint_start = datetime.now()
        self.sprint_end = self.sprint_start + timedelta(days=14)
        
        self.save_data()
        self.refresh_sprint_tasks()
        self.refresh_backlog()
        self.refresh_dashboard()
        
        self.update_status(f"Sprint planned with {len(self.sprint_tasks)} tasks")

    def complete_task(self):
        """Mark selected task as completed"""
        selected = self.sprint_tree.selection()
        if not selected:
            messagebox.showwarning("Warning", "Please select a task to complete")
            return
        
        task_id = int(self.sprint_tree.item(selected[0])['values'][0])
        
        for task in self.sprint_tasks:
            if task['id'] == task_id:
                task['completed'] = True
                break
        
        self.save_data()
        self.refresh_sprint_tasks()
        self.refresh_dashboard()
        self.update_status(f"Completed task {task_id}")

    def new_sprint(self):
        """Start a new sprint"""
        self.current_sprint += 1
        self.sprint_start = datetime.now()
        self.sprint_end = self.sprint_start + timedelta(days=14)
        self.sprint_tasks = []
        
        self.save_data()
        self.refresh_sprint_tasks()
        self.refresh_dashboard()
        self.update_status(f"Started new sprint {self.current_sprint}")

    def refresh_all(self):
        """Refresh all views"""
        self.refresh_dashboard()
        self.refresh_risk_view()
        self.refresh_sprint_tasks()
        self.refresh_backlog()

    def refresh_dashboard(self):
        """Refresh dashboard view"""
        # Clear and rebuild the dashboard tab
        for widget in self.tab_dashboard.winfo_children():
            widget.destroy()
        self.build_dashboard_tab()

    def refresh_risk_view(self):
        """Refresh risk assessment view"""
        # Clear recent assessments
        for item in self.recent_tree.get_children():
            self.recent_tree.delete(item)
        
        # Add recent items
        for item in self.risk_data[-10:]:
            self.recent_tree.insert("", tk.END, values=(
                item['timestamp'], item['asset_id'], 
                item['risk_score'], item['threat_type']
            ))

    def refresh_sprint_tasks(self):
        """Refresh sprint tasks view"""
        for item in self.sprint_tree.get_children():
            self.sprint_tree.delete(item)
        
        for task in self.sprint_tasks:
            self.sprint_tree.insert("", tk.END, values=(
                task['id'], task['description'], 
                task['priority'], task['effort'],
                "Yes" if task.get('completed', False) else "No"
            ))

    def refresh_backlog(self):
        """Refresh backlog view"""
        for item in self.backlog_tree.get_children():
            self.backlog_tree.delete(item)
        
        for task in sorted(self.backlog, key=lambda x: x['priority'], reverse=True):
            if not task.get('completed', False):
                self.backlog_tree.insert("", tk.END, values=(
                    task['id'], task['description'], 
                    task['priority'], task['effort'],
                    task['created']
                ))

    def update_status(self, message):
        """Update status bar"""
        self.status_var.set(message)

    def add_sample_data(self):
        """Add sample data for demonstration"""
        sample_assets = [
            {'asset_id': 'SRV-001', 'department': 'IT', 'threat_type': 'Malware', 
             'vulnerability_score': 7, 'impact_score': 4},
            {'asset_id': 'WS-045', 'department': 'HR', 'threat_type': 'Phishing', 
             'vulnerability_score': 5, 'impact_score': 3},
            {'asset_id': 'DB-002', 'department': 'Finance', 'threat_type': 'SQL Injection', 
             'vulnerability_score': 9, 'impact_score': 5}
        ]
        
        for asset in sample_assets:
            asset['timestamp'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            asset['risk_score'] = min(10, asset['vulnerability_score'] + asset['impact_score'])
            self.risk_data.append(asset)
        
        sample_tasks = [
            {'description': 'Implement new firewall rules', 'priority': 3, 'effort': 5},
            {'description': 'Update vulnerability scanner', 'priority': 1, 'effort': 8},
            {'description': 'Train team on new threats', 'priority': 2, 'effort': 3},
            {'description': 'Conduct security audit', 'priority': 4, 'effort': 10}
        ]
        
        for i, task in enumerate(sample_tasks, 1):
            task['id'] = i
            task['created'] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            task['completed'] = False
            self.backlog.append(task)
        
        self.save_data()

    def load_data(self):
        """Load data from JSON file"""
        try:
            if os.path.exists("cyber_risk_data.json"):
                with open("cyber_risk_data.json") as f:
                    data = json.load(f)
                
                self.risk_data = data.get('risk_data', [])
                self.backlog = data.get('backlog', [])
                self.sprint_tasks = data.get('sprint_tasks', [])
                self.current_sprint = data.get('current_sprint', 1)
                
                sprint_start = data.get('sprint_start')
                if sprint_start:
                    self.sprint_start = datetime.strptime(sprint_start, "%Y-%m-%d %H:%M:%S")
                
                sprint_end = data.get('sprint_end')
                if sprint_end:
                    self.sprint_end = datetime.strptime(sprint_end, "%Y-%m-%d %H:%M:%S")
                
                self.update_status("Data loaded successfully")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load data: {str(e)}")

    def save_data(self):
        """Save data to JSON file"""
        try:
            data = {
                'risk_data': self.risk_data,
                'backlog': self.backlog,
                'sprint_tasks': self.sprint_tasks,
                'current_sprint': self.current_sprint,
                'sprint_start': self.sprint_start.strftime("%Y-%m-%d %H:%M:%S"),
                'sprint_end': self.sprint_end.strftime("%Y-%m-%d %H:%M:%S")
            }
            
            with open("cyber_risk_data.json", 'w') as f:
                json.dump(data, f, indent=2)
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save data: {str(e)}")

if __name__ == "__main__":
    root = tk.Tk()
    app = CyberRiskManagerApp(root)
    root.mainloop()